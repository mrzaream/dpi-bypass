# Architecture and key design decisions

## 1. Goals and non-goals

Goals:

- Modify **outbound** packets of the local machine so DPI equipment cannot
  recognise TLS ClientHellos (SNI), HTTP requests (Host), or fall into a
  blocked QUIC path; no VPN, no remote proxy, no relay.
- Composable, independently testable strategies; nothing hard-coded to one ISP.
- The network must be untouched the moment the tool is stopped, crashes, or is
  uninstalled.
- The part that runs as Administrator must not be reachable by other local
  users in any meaningful way; the GUI must run unprivileged.
- Bounded memory and CPU; traffic that is not interesting costs one filter
  decision in the kernel and is never copied to user mode.

Non-goals: hiding the IP address, anonymity, circumventing IP-level blocks,
encrypting plaintext traffic, being a general firewall.

## 2. Processes and boundary

```
┌──────────────────────────┐        named pipe         ┌────────────────────────────┐
│ dpi-gui.exe (user)       │  \\.\pipe\dpi-bypass-      │ dpi-service.exe (SYSTEM,   │
│ Win32 window + tray icon │  control, DACL-limited    │ via SCM "DpiBypass")       │
│ no packet access         │◄──── length-prefixed ────►│ WinDivert + engine + probes│
└──────────────────────────┘        JSON frames        └────────────────────────────┘
```

- `dpi-service.exe run` is the SCM entry point (`StartServiceCtrlDispatcherW`).
  `dpi-service.exe console` runs the same stack in a terminal for testing.
  `dpi-service.exe verify` checks the WinDivert hashes.
- The service reports `SERVICE_STOP_PENDING` on stop/shutdown, sets a global
  flag, closes the WinDivert handle (which releases every packet it still
  holds), joins the pipe threads, reports `SERVICE_STOPPED`.
- The GUI is a plain Win32 window with standard controls and a tray icon
  (`Shell_NotifyIconW`). Closing the window hides it; the tray menu has
  Show / Start-Stop / Exit. Slow calls (Auto-tune, Diagnose, which take tens of
  seconds) run on a worker thread and report back to the UI thread through an
  `mpsc` channel polled by a 500 ms timer. Status and log polling run on the
  UI thread over a persistent connection.

### IPC protocol (`dpi-core/src/ipc.rs`)

- Frame: little-endian `u32` length + UTF-8 JSON. Max frame 4 MiB in the shared
  codec; the **server** additionally rejects requests over 256 KiB before
  allocating, so a hostile client cannot exhaust service memory.
- Requests: `Ping`, `Status`, `Start`, `Stop`, `GetConfig`, `SetConfig`,
  `Autotune { domains, attempts }`, `Diagnose { domains }`, `TailLog`, `ClearLog`.
- Responses: `Pong`, `Status`, `Config`, `Autotune`, `Diagnoses`, `Log`, `Ok`,
  `Error`.
- Each connection is one request/response loop; the service allows 8 concurrent
  pipe instances. Clients retry `ERROR_PIPE_BUSY` with `WaitNamedPipeW`.

### Pipe access control

`CreateNamedPipeW` receives a security descriptor converted from
`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`:

| SID | Access |
|---|---|
| `SY` LocalSystem | full |
| `BA` Built-in Administrators | full |
| `IU` Interactive users (logged-on local users) | read/write |
| everyone else (network, anonymous, service accounts) | none |

`PIPE_REJECT_REMOTE_CLIENTS` is also set. Read/write is what a client needs to
exchange frames; configuration changes (Auto-tune, Start/Stop, DoH toggles) are
therefore available to any interactive local user by design (they are the
machine's users, not a privilege boundary), while SYSTEM/Administrators can
always take the pipe over. The service never accepts paths or commands from
clients: requests are a closed enum, domains are normalised and capped, and
every action uses the engine's own bounds.

## 3. Capture and re-injection (Windows)

- One WinDivert handle at `WINDIVERT_LAYER_NETWORK`, filter
  `outbound and !loopback and (tcp.DstPort == 443 or tcp.DstPort == 80 or udp.DstPort == 443 or udp.DstPort == 53)`.
  Everything else is never queued to us. Loopback is excluded so the local DNS
  stub resolver and inter-process traffic are not touched.
- The service resolves the DLL functions at run time with `LoadLibraryW` /
  `GetProcAddress` (no import library needed), and pins the SHA-256 of the
  official 2.2.2-A binaries before loading anything. `WinDivert64.sys` sits
  next to the DLL; WinDivert installs it on demand at first open.
- Queue parameters: length 512, time 2000 ms, size 1 MiB.
- Receives use `WinDivertRecvEx` with a manual-reset event and `OVERLAPPED`
  (pending receive + `WaitForSingleObject` up to 40 ms). A timed-out wait is
  the timer tick: the engine's hold timers flush, and the runner executes the
  resulting instructions. There is no second thread touching the handle.
- Injection uses `WinDivertSend` with an address built by us: `Outbound` set for
  network-bound packets, clear for the inbound answers we synthesise (DNS
  replies), `IPv6` derived from the packet's version nibble, and the `Impostor`
  bit set. Note WinDivert's documented behaviour for impostor packets: it
  decrements `ip.TTL` / `ipv6.HopLimit` by one before reinjection, so a decoy
  built with `LowTtl(4)` is on the wire with TTL 3 (real segments are
  unaffected in practice).
- **Checksums**: the address's checksum bits are left at 0 so WinDivert passes
  our bytes as-is; the engine computes truthful IPv4/TCP/UDP checksums for
  every packet it builds and writes a deliberately *wrong* TCP checksum into
  decoys that ask for `BadChecksum`.
- On ANY exit path the handle is shut down and closed. WinDivert returns
  packets it holds that were never re-injected to the stack untouched — this is
  the "restore on crash/stop/uninstall" mechanism, together with the SCM
  restart policy.

### Preventing reprocessing of injected packets

Three independent layers:

1. **Direction**: injected outbound packets go out after the capture point, and
   the filter only takes outbound; DNS replies are inbound. Neither is
   recaptured by our own handle.
2. **Impostor bit**: set on every packet we inject; WinDivert surfaces it in
   the address of packets seen by any other handle.
3. **Fingerprint table**: `engine::InjectionTracker` stores canonical
   fingerprints (checksum fields zeroed) of injected packets in a bounded set
   (4096 entries, oldest evicted first). If a packet ever comes back (for
   example a second WinDivert handle at the same priority, or a filter driver
   that re-injects), the engine matches it and emits `PassOriginal` without
   touching it, counting `injected_recaptures`.

A bounded number of injections is kept per flow; the tracker drops the oldest
fingerprints when full so a captured copy older than the window is handled by
the other two layers.

## 4. Engine (`dpi-core`)

Platform-independent, no I/O, no OS calls. Input: raw captured packet bytes and
`now_ms`. Output: a list of instructions and events.

### Instructions

- `PassOriginal` — re-inject the captured packet byte-for-byte.
- `Drop` — swallow it (QUIC block).
- `Send { bytes, bad_checksum }` — inject newly built packets (segments,
  decoys, reordered segments).
- `DohQuery { wire_query, original_packet }` — the runner resolves over DoH and
  synthesises the inbound reply, or forwards `original_packet` on failure.

### Flow state machine (`engine.rs`)

A flow is keyed by (src IP, dst IP, src port, dst port, protocol). Flows are kept
in an insertion-ordered map capped at `max_flows` (oldest decided flow is
evicted when full; flows that are still holding segments are evicted only as a
last resort, after flushing what they hold).

Decision path for an outbound TCP packet to 80/443 (UDP 443 and DNS handled
separately):

1. Packet parse failure → pass. A flow that never parses is never modified.
2. Injection fingerprint hit → pass unchanged.
3. Engine suspended (bypass off, or probing) → pass.
4. Flow already decided (bypassed / excluded / unknown protocol) → pass.
5. First payload segment of a flow:
   - is it HTTP with a Host that matches the rules, or TLS with a parsable
     ClientHello whose SNI matches the rules? (Syncookies or small segments
     without a complete header are held, not guessed.)
   - Host/SNI not matched by include, or matched by exclude → mark bypassed,
     pass.
   - matched → plan the strategy on `PayloadContext` (the parsed header info,
     sequence number, flags, TTL) and emit the planned segments.
6. **Holding**: a ClientHello or HTTP request can span several TCP segments.
   The engine buffers up to `max_hold_segments` payload segments of a flow
   while the accumulated bytes do not yet parse, and waits up to
   `hold_timeout_ms`. When the header completes, it plans once over the whole
   combined payload (so a split "mid-SNI" is computed from real SNI position
   even if the SNI arrived in a second segment). When the timeout expires or the
   flow is aborted, the held segments are flushed as originals (byte-for-byte,
   original sequence numbers) — never dropped or rewritten.
7. Segments after the first payload are passed unchanged. Why this is safe
   even for TLS record fragmentation: the planner only re-cuts the bytes it
   captured (a single contiguous byte range ending where the first segment
   ended). The byte stream is identical, each fragment gets the sequence number
   corresponding to its offset in that range, and the original next segment's
   sequence number (`first seq + payload length`) is still exactly the next
   byte. Nothing after the first payload needs rewriting.
8. QUIC: outbound UDP/443 is dropped for included flows while `quic_block` is
   on; excluded flows pass. This makes browsers fall back to TCP.
9. DNS: outbound UDP/53 queries for included names (A/AAAA) become a
   `DohQuery`; all others pass. When `doh.enabled` is false, all DNS passes.
10. IPv6: the same logic runs over the IPv6 header (extension-header walking is
    bounded); builders and checksum pseudo-headers support v6.

### Strategy language (`strategy.rs`)

`Strategy { name, steps: Vec<Step> }`, where `Step` is:

| Step | Effect |
|---|---|
| `Decoy(DecoySpec)` | Emit a fake first segment before the real one. Payload: `Auto` (protocol-matching), `FakeTls` (decoy_host), `FakeTlsCorrupt` (trailing junk), `FakeHttp`. Variant: `Plain`, `LowTtl(ttl)`, `BadChecksum`, `OutOfWindow { delta }`, `LowTtlBadChecksum(ttl)`. Decoys always start with a different sequence-space anchor where the variant requires it (out-of-window) and never contain real application bytes. |
| `Segment(SegmentSpec)` | Cut the first payload at resolved positions. Cuts: `Fixed(n)`, `SniOffset(n)` (relative to the SNI hostname, negative allowed), `SniMid`, `SniStart`, `SniEnd`, `HostMid`, `HostStart`, `RecordStart(k)`, `RecordHeaderEnd`, `RecordMid`; plus `fallback` absolute offsets used when none of the symbolic cuts resolve (this is how a TLS-oriented strategy still does something sensible for HTTP). |
| `Reorder(ReorderSpec)` | Reverse the order in which the planned real segments are sent (decoy stays first). |
| `TlsRecordFragment(TlsRecordFragmentSpec)` | Add cuts at TLS record boundaries / header ends / record middles so the first record is split at record-structural positions. |
| `HttpHostVariation(HttpHostSpec)` | Case-randomise the `Host` header name and host value in an HTTP request (same length, so length-based checksums and offsets stay valid). |

The planner (`plan_strategy`) is a pure function returning `Vec<PlannedSegment>`
(payload bytes, sequence number, TTL, flags, bad_checksum, decoy) that the
engine turns into packets with `packet::build_tcp_segment`, which recomputes
all checksums and handles IPv4/IPv6 pseudo headers. **TLS record
fragmentation** is implemented this way: the captured payload is re-cut at
record-structural positions (header end, record middle, record boundaries) and
each piece gets the sequence number of its byte range. The total number of
bytes is unchanged, so the next original segment — whose sequence number the
local TCP stack computed for the full length — follows directly. Cuts that
fall outside the captured payload are not resolved and are skipped, so a
record that extends into a later segment is simply left to the ordinary
segmentation cuts.

Why in-band and not a local proxy: no sockets, no ports, no TLS termination, no
certificates, no proxy settings; the OS TCP stack is untouched.

### Bounds

- flow table ≤ `max_flows` (64..8192), held payload bytes ≤ `max_hold_segments`
  (1..24) segments per flow, timers ≤ 2000 ms.
- events ring 256, injection tracker 4096 fingerprints.
- one packet buffer reused; a packet on a decided flow allocates nothing.
- per-packet log lines are aggregated: with domain logging off, `FlowExcluded`
  is reported as a count per second and `QuicDropped` as one line per second
  with the number of drops, so browsers' QUIC traffic cannot flood the log.
  `EngineStats` counters stay exact.

### Performance model

`cargo run --release -p dpi-sim --example hotpath` measures the engine offline.
Reference figures (2 vCPU cloud VM, this source tree):

| Path | Cost | What it is |
|---|---|---|
| decided flow | ~45 ns/packet | header parse, tracker lookup, flow lookup; no allocation |
| decide | ~1.9 µs/flow | hold + parse + plan + build/inject 3 packets, once per connection |

Both are orders of magnitude below WinDivert's own kernel/user transition per
packet, so the engine is not the throughput limit. The implementation choices
that matter here:

- The flow table is keyed by a packed 40-byte `Copy` tuple and hashed with a
  keyed word hasher (the multiplier is the per-engine secret); SipHash over a
  nested `(IpAddr, u16, IpAddr, u16, u8)` cost more than the rest of the path.
- The injection fingerprint and the location key are word-at-a-time hashes
  (eight bytes per step); the previous byte-wise FNV chain needed ~440 ns for
  a 300-byte packet, now ~70 ns.
- Checksums are summed eight bytes at a time; the result is identical to the
  byte-wise definition (unit-tested against it).
- Held segments, planned segments and built packets are moved, never cloned;
  a complete ClientHello is parsed exactly once per flow; the decoy
  ClientHello is assembled in one buffer.

## 5. Service pipeline (`dpi-service`)

`runner::Runner` is platform-independent and used directly by tests with a mock
`PacketIo`; `WindivertIo` is the Windows implementation.

- `process(raw)`: lock shared state → `engine.handle(raw, now)` → take events →
  log them (domains only if `log_domains`) → execute instructions.
- `Instruction::DohQuery`: the runner owns a bounded TTL cache (`DohCache`, up to
  `doh.cache_entries`). Cache hit → build an inbound reply from the cached
  addresses immediately. Miss → the original query is parked in a bounded
  table (64 entries) and the lookup is handed to a pool of three DoH worker
  threads (`resolver.post(wire)`: WinHTTP, POST `application/dns-message`,
  every phase bounded by `doh.timeout_ms`, 4 KiB response cap). **The capture
  thread never waits on DoH.** Before each packet and on each capture timeout
  the runner delivers finished answers (adapted as below, injected as an
  inbound UDP reply) and releases originals whose lookup failed or has been
  pending past `doh.timeout_ms` + 1.5 s (`doh_failed`, original forwarded
  untouched). Retransmissions of a query already in flight are coalesced onto
  the same lookup and each gets its own reply; queries beyond the bound are
  forwarded immediately rather than held. On shutdown every parked query is
  released before the WinDivert handle closes.
- `dns::adapt_doh_response`: for A/AAAA queries the answer set is rebuilt as a
  compact, fresh response (client's transaction ID, TTL clamped 30–300 s),
  which also normalises the response so poisoned/forged answer sections cannot
  ride along. For other record types a response is passed through only if it
  echoes the same question; otherwise the query is forwarded normally.
- `Tick`: on each capture timeout the runner calls `engine.tick(now)`, logging
  and executing any flushed segments.

`Control` (`control.rs`) is the request dispatcher, also unit-tested with a
fake probe. It owns `Arc<Mutex<Shared>>` (engine, config, logger, counters,
`busy` marker) and `ConfigStore`.

### Auto-tune

1. Domains: request list, else the include list; cleaned (scheme/path/port
   stripped, lowercased), sorted, deduplicated, capped at 4 per run.
2. Each domain is resolved once with the system resolver, falling back to DoH.
3. For every preset in `autotune::presets()` (12), for each (domain, IP),
   `attempts` times (default 2):
   - `engine.set_trial(Some(TrialOverride { domain, strategy: Some(preset) }))`
     — the engine temporarily treats this domain as included and uses this
     strategy regardless of config;
   - run `probe::tcp_tls_probe`: TCP connect to IP:443 with 2.5 s timeout, send
     a real ClientHello for the domain (built by `tls::build_client_hello`),
     read the first record and require a ServerHello (handshake type 2);
   - record success and wall latency; clear the trial.
4. `autotune::rank`: filter to trials with at least one success, order by
   success rate desc, median latency of successful probes asc, preset catalog
   order as final tie-break.
5. The best preset is written to `config.strategy`,
   `config.network_profiles[network_id]`, saved atomically, applied to the
   running engine. No success → report explains that either IP blocking or a
   non-intercepting engine is likely.

Auto-tune must run with the bypass engaged (`running = true`); otherwise the
control plane refuses with a clear message.

### Diagnostics

`classify(&ProbeReport)` in `dpi-core::diagnostics` is a pure function over:

- `DnsCheck { system_ips, doh_ips, system_error, doh_error }`
- `ProbeSet direct` — TCP outcome, TLS outcome, QUIC responded — run with the
  engine passing this domain untouched (trial override with `strategy: None`
  makes the engine suspend processing for that domain only);
- `ProbeSet with_bypass` — the same probes through the active strategy.

The probes are real TCP/TLS/UDP exchanges to the resolved IP:443. QUIC uses a
long-header datagram with an unsupported version and looks for a Version
Negotiation reply. The classifier produces an ordered list of `Finding`s
(DNS tampering, SNI filtering, connection reset, QUIC blocking, IP blocking,
bypass effective/ineffective, no filtering, inconclusive), a primary finding, a
`can_local_help` flag and a recommendation string. `can_local_help` is false
when the evidence points at IP-level blocking or when nothing local can change
the outcome.

### Network identity

`win::netinfo::network_id()` reads the IPv4 routing table
(`GetIpForwardTable`) and picks the best default route: `gw-<gateway>-if<index>`.
No external service is asked. `DPI_BYPASS_NETWORK_ID` overrides it for tests.
If there is no default route it is `no-default-route`.

### Logging and configuration

- `config.json` in `%ProgramData%\DpiBypass` (override: `DPI_BYPASS_DATA_DIR`).
  Loads default on missing; a corrupt file is moved to `config.json.bad`.
  Writes are atomic (temp + rename). `Config::sanitized()` clamps every numeric
  field and repairs invalid strings on load and before save.
- `dpi-bypass.log`: UTC ISO-8601 lines, rotated to `.log.1` at 1 MiB. A
  400-line ring backs the GUI's log view. Each line is built once and moved
  into the ring after it is written; the rotation bound is tracked in memory
  instead of a `metadata()` call per line. Domain names are included only when
  `log_domains` is true; the engine itself strips them from events otherwise,
  so they never reach the logger.

## 6. Thread model

Service: SCM/main thread (dispatcher → `run_stack`), the capture loop runs on
that same service thread, `MAX_CLIENTS` (8) pipe acceptor threads block in
`ConnectNamedPipe`/`ReadFile`, three DoH worker threads resolve intercepted DNS
queries (results are delivered by the capture loop, which is the only thread
that injects packets), plus a short-lived worker thread per Auto-tune /
Diagnose (they are synchronous within their pipe thread, so up to 8 at once is
the hard bound). The GUI worker is one thread per slow request, serialised by a
`worker_running` flag.

Shutdown order (`runtime::run_stack`): set stop → capture loop exits → handle
shutdown + close (packets released) → pipe server woken by `pipe::wake` (connects
to each acceptor so they observe `stop`) → threads joined → state marked not
running. If WinDivert cannot be opened at startup, the pipe server is still
started so the GUI shows the error, and the engine stays in pass-through.

## 7. Testing strategy

- Pure functions everywhere: parsers, planner, classifier, ranker, IPC codec,
  form mapping. Unit tests live beside the code.
- Malformed-input suite over every parser with a deterministic pseudo-random
  mutator plus hand-built hostile cases.
- A simulated filter (`dpi-sim`): a rule-based middlebox that inspects the
  first payload bytes of each connection (SNI substring, split-ClientHello
  assembly across in-order segments, RST injection on match, UDP/443 drop, TTL
  expiry, bad-checksum drop) and a simulated TCP server that reassembles
  in-order segments and answers with a ServerHello. Integration tests drive
  every preset through it and assert both the blocked baseline and the bypass.
- The service's `Runner` and `Control` are exercised on the host with mock IO,
  a mock DoH resolver and a fake network probe: the DoH path (interception,
  cache, fallback, a lookup that never blocks other packets, coalesced
  retransmissions, the bounded pending table, timeout fallback and release on
  shutdown), Auto-tune (ranking, saving, no-success and unresolvable cases),
  diagnostics (findings + engine-state restoration) and config persistence
  are covered without Windows.
- Windows-only code (FFI, pipe, SCM, Win32 window) is type-checked with
  `cargo check --target x86_64-pc-windows-gnu` and must be validated on Windows.

## 8. Known risks to verify on a real network

- Overlapped `WinDivertRecvEx` semantics and whether a 40 ms wait tick is
  enough for the hold timer precision.
- DoH now runs off the capture thread, so a slow or blocked DoH server only
  costs DNS latency. Each lookup still opens a fresh WinHTTP session (a TLS
  handshake per query); reusing the session would cut the typical answer time
  and is the next improvement if `doh.timeout_ms` proves tight in practice.
- Some Windows configurations (third-party LSP/firewall drivers) can stack with
  WinDivert; injection errors are logged as "inject failed".
- The actual middleboxes on the user's line: which strategy wins is what
  Auto-tune measures, not something tests can predict.
