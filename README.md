# DPI Bypass

A Windows 10/11 desktop application that restores access to sites and services
disrupted by DPI-based filtering by changing how **your own** outbound packets
leave your PC — the same category of tool as GoodbyeDPI and zapret.

- **No VPN, no remote proxy, no third-party relay.** Traffic still goes straight
  from your computer to the site; only the shape of the first packets of each
  connection is changed so filtering equipment cannot recognise it.
- **Read this first:** this tool does **not** hide your IP address, does not
  encrypt anything that was not encrypted already, and does **not** make you
  anonymous. The site you visit still sees your real address, and your ISP can
  still see which sites you connect to.
- A privileged engine service does the packet work (WinDivert). An unprivileged
  desktop window controls it over an access-controlled named pipe. A system tray
  icon keeps it reachable when the window is closed.

> The default include list focuses on YouTube and X/Twitter (`youtube.com`,
> `googlevideo.com`, `ytimg.com`, `youtube-nocookie.com`, `x.com`,
> `twitter.com`, `twimg.com`, `t.co`). Edit it in the window to cover other
> sites. Everything not included (and everything excluded) is passed through
> untouched.

## How it works (short version)

```
  your apps
     │  outbound packets (TCP 80/443, UDP 443, DNS only — nothing else is captured)
     ▼
  WinDivert handle (network layer, outbound, not loopback)
     │  captured packet → engine makes a decision
     ▼
  dpi-core engine: flow tracking → recognises TLS ClientHello / HTTP Host / DNS
     │  strategy: split the ClientHello (even mid-SNI), reorder segments,
     │            fragment the TLS record in-band with correct sequence numbers,
     │            send low-TTL / bad-checksum / out-of-window decoys, vary the
     │            HTTP Host header, drop UDP/443 to force TCP, answer DNS over HTTPS
     ▼
  WinDivert inject: modified packets go out; the original is dropped
```

The full design (subsystems, flow state machine, safety properties, pipe
security, thread model) is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Project structure

```
dpi-bypass/
├── Cargo.toml                 workspace (edition 2021, Rust 1.78+)
├── crates/
│   ├── dpi-core/              platform-independent engine
│   │   ├── src/packet.rs      IPv4/IPv6, TCP, UDP parsing/building, checksums
│   │   ├── src/tls.rs         ClientHello builder and SNI parser (multi-segment)
│   │   ├── src/http.rs        HTTP request parsing, Host header variations
│   │   ├── src/dns.rs         DNS query/response parsing, DoH answer adaption
│   │   ├── src/strategy.rs    composable strategy steps and the segment planner
│   │   ├── src/engine.rs      flow table, hold/flush timers, injection tracker
│   │   ├── src/rules.rs       include/exclude domain matching
│   │   ├── src/autotune.rs    strategy presets, ranking, network profiles
│   │   ├── src/diagnostics.rs findings classification ("what is blocking you")
│   │   ├── src/ipc.rs         pipe protocol (length-prefixed JSON) and SDDL
│   │   └── tests/malformed.rs malformed-input suite
│   ├── dpi-sim/               simulated DPI filter and TCP server for tests
│   ├── dpi-service/           privileged side
│   │   ├── src/runner.rs      capture → engine → inject loop (+ graceful flush)
│   │   ├── src/control.rs     request handling, Auto-tune and Diagnose runs
│   │   ├── src/probe.rs       TCP/TLS/QUIC probes, system vs DoH resolution
│   │   ├── src/doh.rs         DoH transport trait (RFC 8484 POST)
│   │   ├── src/logger.rs      local rotating log, bounded in-memory ring
│   │   ├── src/config_store.rs atomic config.json persistence
│   │   ├── src/win/ffi.rs     small audited FFI (WinDivert, WinHTTP, SCM, pipes)
│   │   ├── src/win/windivert_io.rs  overlapped WinDivert capture/inject
│   │   ├── src/win/pipe.rs    named-pipe server/client with DACL
│   │   ├── src/win/service.rs SCM entry point, start-type control
│   │   ├── src/win/runtime.rs wiring, hash check, shutdown
│   │   ├── src/win/netinfo.rs default gateway → per-network profile key
│   │   └── src/win/doh_winhttp.rs  DoH over WinHTTP
│   └── dpi-gui/               unprivileged desktop window
│       ├── src/ui_model.rs    form/config mapping and status/log text (tested)
│       └── src/win/           Win32 window, controls, tray icon, pipe client
├── fuzz/                      cargo-fuzz targets (packet, TLS, HTTP, DNS, engine)
├── vendor/windivert/          official signed WinDivert 2.2.2-A x64 files + LGPL
├── scripts/build.ps1          build + hash check + package into dist\ and a zip
├── installer/install.ps1      install, register and start the service
├── installer/uninstall.ps1    stop, delete service, remove driver/files
├── docs/ARCHITECTURE.md       architecture and key design decisions
├── THIRD_PARTY_NOTICES.md     WinDivert / LGPL notice
└── README.md
```

## Requirements

- Windows 10 or 11, x64.
- [Rust](https://rustup.rs) 1.78 or newer with the `x86_64-pc-windows-msvc`
  target and the Visual Studio Build Tools (C++ linker).
- Administrator rights **only** for `install.ps1` / `uninstall.ps1` and for
  running the service. The GUI runs as a normal user.

## Build

From a PowerShell in the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
```

This runs the tests, builds release binaries, checks the SHA-256 of
`WinDivert.dll` and `WinDivert64.sys` against the pinned official values,
copies everything into `dist\`, and produces `DpiBypass-0.2.0-win64.zip`.

Manual equivalent:

```powershell
cargo test --workspace
cargo build --release -p dpi-service -p dpi-gui
# then copy, next to each other:
#   target\release\dpi-service.exe, dpi-gui.exe
#   vendor\windivert\x64\WinDivert.dll, WinDivert64.sys
#   vendor\windivert\LICENSE  →  WinDivert-LICENSE.txt
```

The Rust dependencies are only `serde`, `serde_json` and `sha2`. Windows APIs
are called through small FFI bindings in the source, so the build needs no
Windows binding crates and works offline once the crates are in the cargo cache.
`cargo check --target x86_64-pc-windows-gnu` also compiles the Windows-only
service code on Linux for a quick syntax/type check (it does not link).

## Install

Open an **Administrator** PowerShell in `dist\` (or in the folder where you
extracted the zip) and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The installer:

1. verifies the WinDivert files by SHA-256 (and reports their Authenticode
   signature status) and refuses to install on mismatch;
2. copies the programs to `%ProgramFiles%\DpiBypass`;
3. registers the `DpiBypass` service (demand start by default, automatic with
   `-StartWithWindows`) with restart-on-crash recovery;
4. creates Start Menu and Desktop shortcuts for the GUI;
5. starts the service and confirms it is running.

Options: `-InstallDir <path>`, `-StartWithWindows`, `-NoStart`, `-NoShortcut`.

To try it without installing, run in an Administrator terminal:

```powershell
.\dpi-service.exe verify      # hash check
.\dpi-service.exe console     # run the engine in the foreground; Ctrl+C stops it
.\dpi-gui.exe                 # in a second, normal terminal
```

## Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

It stops the service (closing the WinDivert handle releases every held packet
untouched), deletes the service and the on-demand WinDivert driver service,
removes shortcuts, the program folder and `%ProgramData%\DpiBypass` (use
`-KeepSettings` to keep settings and logs).

## Usage

Open **DPI Bypass** from the Start Menu or Desktop. Closing the window hides it
to the tray; the bypass keeps running. Right-click the tray icon for
*Show window*, *Start/Stop bypass*, *Exit*.

| Control | What it does |
|---|---|
| **Start bypass / Stop bypass** | One click. Stopped means the engine passes **every** captured packet through unchanged (the service stays loaded, WinDivert holds nothing). |
| **Included domains** | Domains to process; subdomains are included. Empty list = all domains. One per line; `example.com`, `https://example.com/path` and `*.example.com` are accepted. |
| **Excluded domains** | Domains that must never be modified. Exclusions win over inclusions (useful for banking, work VPN portals, captive portals). |
| **Strategy profile** | One of the built-in presets (see below). The line under the box describes what it does. |
| **Block QUIC (UDP 443)** | Drops outbound UDP/443 for included domains so browsers fall back to TCP (where TLS strategies apply). On by default. |
| **Use DNS over HTTPS** | For included domains, DNS A/AAAA queries are answered over HTTPS instead of the (possibly poisoned) system resolver. On by default. Lookups run on worker threads and never delay other traffic; if DoH fails or does not answer within the configured timeout, the original query is forwarded untouched. |
| **Log domain names** | Off by default. When off, log lines describe events without domain names. |
| **Start with Windows** | Sets the service to automatic start or demand start. |
| **Apply settings** | Saves to `%ProgramData%\DpiBypass\config.json`; most settings take effect immediately. |
| **Diagnose** | Tests each included domain and explains what kind of blocking is present. |
| **Auto-tune** | Tests every strategy against the included domains and saves the best one as the profile for the current network. |
| **Activity log** | Last events from the service; stays on this PC. |

### Strategy presets

| Name | Technique |
|---|---|
| `split_sni` | TCP-segments the ClientHello at the middle of the SNI hostname. |
| `split_sni_disorder` | Splits mid-SNI and sends the segments out of order. |
| `split_early_disorder` | Splits inside the first bytes of the TLS record and reorders. |
| `record_frag_split` | Splits the first TLS record at the 5-byte header boundary and mid-record; each piece gets its own TCP segment with the correct sequence number, and the total byte count is unchanged so later segments stay in order. |
| `fake_ttl_split` | Sends a low-TTL decoy ClientHello (different SNI, never reaches the server) then the real ClientHello split mid-SNI. |
| `fake_ttl_disorder` | Same decoy plus out-of-order real segments. |
| `fake_oow_split` | Decoy with an out-of-window sequence number (ignored by the server) then split. |
| `fake_badsum_split` | Decoy with an invalid TCP checksum (dropped by the server's stack) then split. |
| `fake_ttl_badsum_disorder` | TTL decoy + corrupt-checksum decoy + split + reorder. |
| `fake_corrupt_ttl_disorder` | Decoy carrying corrupted ClientHello bytes at low TTL, split, reorder. |
| `http_variant_split` | For plain HTTP: randomises the ASCII case of the `Host:` header name and host value (length-preserving) and splits the request. |
| `full_combo` | Decoy + split mid-SNI + reorder + TLS record/header cuts + HTTP Host variation. |

Every preset is a `Strategy` made of independent steps (`decoy`, `segment`,
`reorder`, `tls_record_fragment`, `http_host_variation`); they compose in any
order, and the decoy variant can be low TTL, bad checksum, out-of-window
sequence or corrupted payload. The JSON config can hold any combination.

### Auto-tune

1. Put the sites that are blocked on your line into **Included domains**
   (e.g. `youtube.com` and `x.com`), click **Apply settings**, and make sure
   the bypass is **On**.
2. Click **Auto-tune**. The service resolves each domain, then for every preset
   opens a TCP connection to the resolved IP, sends a real TLS ClientHello for
   the domain through the live engine, and checks whether a ServerHello comes
   back. Each preset is tried 2 times per domain.
3. The presets are ranked by success rate, then median latency. The best one is
   saved as the profile for this network (keyed by default gateway + interface
   index) and applied immediately. The full ranking is shown.

Auto-tune tests the real path: it is not enough that a strategy looks right in
theory, the engine must actually see and modify the connections, so run it with
the service running and the bypass on. If no strategy succeeds, the network is
probably blocking at IP level (see Diagnostics) or the engine is not seeing your
traffic (check that Windows Defender Firewall / another filter driver is not
interfering and that the service log shows flows).

### Diagnostics

For each domain, **Diagnose** compares the system resolver with DoH, then
probes TCP/443, TLS and UDP/443 directly (bypass suspended) and again through
the active strategy, and reports the primary finding:

| Finding | Meaning | Can local packet tricks help? |
|---|---|---|
| DNS tampering / poisoning | System DNS answers differ from DoH answers (missing, extra or suspicious addresses). | Yes — enable DoH (or use an encrypted resolver in the browser). |
| SNI filtering | TCP connects, ClientHello sent, but the handshake is dropped or reset before a ServerHello; the same happens for the SNI hostname only. | Yes — splitting / decoys hide the SNI; Auto-tune. |
| Connection reset | TCP connects, then an immediate RST. | Often yes (the reset is triggered by the ClientHello contents). |
| QUIC (UDP 443) blocked | UDP/443 gets no response while TCP/443 is reachable. | Partly — blocking QUIC yourself forces the browser onto TCP, where the TLS strategies apply. |
| IP-level blocking | TCP connect to the resolved address times out/fails with no DPI reaction, and the bypass makes no difference. | **No.** The address itself is blocked or null-routed; local packet manipulation cannot fix that. Use another address (CDN/IPv6), or a tunnel outside this tool's scope. |
| Bypass effective | Direct probe fails, the active profile succeeds. | Working. |
| Bypass ineffective | Direct probe fails and the active profile still fails. | Try Auto-tune, another strategy, or check the log. |
| No filtering detected | Direct probe works. | Nothing to bypass for this domain. |

The last line of each diagnosis states explicitly whether local packet handling
can help and what to do next.

### Per-network profiles

The network key is `gw-<default gateway>-if<interface index>` (for example
`gw-192.168.1.1-if12`). It is derived locally from the routing table and says
nothing about you; it simply lets home Wi-Fi, a mobile hotspot and an office
LAN have different best strategies. Auto-tune writes
`network_profiles["<key>"] = "<preset>"` to the config. Profiles can be
inspected in `config.json`.

## Privacy

- **No telemetry, no analytics, no update pings, no network calls other than
  the ones your own traffic and the optional DoH endpoint make.**
- Logs are local: `%ProgramData%\DpiBypass\dpi-bypass.log` (rotated at 1 MiB)
  and an in-memory ring shown in the window.
- **Domain logging is off by default.** Log lines then contain only event kinds,
  IPs, ports and counts.
- Config and logs are plain files in `%ProgramData%\DpiBypass`. They are not
  encrypted; exclude domains you consider sensitive from diagnostics and
  Auto-tune.
- DNS over HTTPS, when enabled, resolves **included** domains by POSTing to
  `https://cloudflare-dns.com/dns-query` (configurable in `config.json`). Those
  queries go to Cloudflare rather than your ISP's resolver — that is the point,
  but it is a third party. Disable it if you prefer the system resolver.
- Decoy packets use `www.microsoft.com` as the fake SNI/Host (configurable).
  The decoy never reaches the destination server (low TTL of 2–6 hops, bad
  checksum, or out-of-window sequence) and carries no real data.

## Reliability and safety properties

- **Restore on stop:** when the bypass is switched off every packet is
  re-injected unchanged; when the service stops, every packet held by WinDivert
  that has not been re-injected is released by the driver unmodified when the
  handle closes (after `WinDivertShutdown`).
- **Crash:** the service process dying closes the handle; the driver returns
  queued packets untouched. The SCM restarts the service, which reloads the
  saved config. The GUI simply reconnects.
- **Uninstall:** `uninstall.ps1` stops the service, removes the service, the
  WinDivert driver and the files. Nothing remains that touches traffic.
- **Injected packets are never reprocessed:** injection uses the network layer
  on the outbound-only filter (injected DNS replies are inbound and are not
  captured at all), injected packets are marked as impostors, and the engine
  keeps a bounded fingerprint table of injected packets so a re-captured one is
  passed straight through and counted.
- **Bounded resources:** WinDivert queue 512 packets / 1 MiB, flow table
  clamped to 64–8192 flows (default 2048), at most 24 held segments per flow
  (default 8) and a 50–2000 ms hold timeout (default 250 ms), DoH cache 16–2048
  entries (default 256), injected-packet fingerprint table 4096 entries,
  256-event engine ring, log ring 400 lines, request frames capped at 256 KiB on
  the server.
- **Malformed input:** every parser (IPv4/IPv6, TCP, UDP, TLS ClientHello,
  HTTP request, DNS, pipe frames) has unit tests plus a mutation suite
  (`crates/dpi-core/tests/malformed.rs`) and cargo-fuzz targets; the engine
  passes malformed packets through untouched rather than guessing.
- **WinDivert:** only the official signed 2.2.2-A x64 binaries are bundled;
  their SHA-256 is pinned in the code and re-checked by the service at every
  start, by `dpi-service verify`, and by the build and install scripts. The
  files are unmodified and the LGPL v3 license is shipped alongside
  (`WinDivert-LICENSE.txt`); see `THIRD_PARTY_NOTICES.md`.
- **Access control:** the pipe's DACL is
  `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`: SYSTEM and Administrators full
  control, interactive users read/write, everyone else none; remote pipe
  clients are rejected. Pipe instances are limited (8). The GUI never needs
  elevation and never touches packets.

## Antivirus warnings

This kind of tool **is expected to trigger antivirus and SmartScreen warnings**.
GoodbyeDPI, zapret and many WinDivert applications are routinely flagged,
sometimes as "HackTool", "RiskWare", "Malware" or "PUA", because they load a
kernel driver and modify network packets — the same behaviour malware would use.

- `WinDivert64.sys` is the official driver, signed by the WinDivert project; the
  installer shows its Authenticode status.
- Check the SHA-256 of `WinDivert.dll` and `WinDivert64.sys` against the values
  in this README / `vendor/windivert/SHA256SUMS` and compare them with the
  upstream release notes at <https://github.com/basil00/WinDivert/releases/tag/v2.2.2>.
  `dpi-service.exe verify` does this for you.
- `dpi-service.exe` and `dpi-gui.exe` are not code-signed (code-signing
  certificates cost money); SmartScreen will say "unknown publisher". Only run
  builds you made yourself from this source or that came from a source you
  trust.
- If your AV quarantines a file, do **not** disable real-time protection
  globally. Add an exclusion for the install folder (`%ProgramFiles%\DpiBypass`)
  or restore the file and report it as a false positive; if your organisation
  forbids such tools, do not run it there.
- Some antivirus products block driver loading until the machine is rebooted
  after installation.

## Troubleshooting

| Symptom | What to check |
|---|---|
| Window says "Service: NOT CONNECTED" | Is the `DpiBypass` service running (`Get-Service DpiBypass`)? Start it from an Administrator terminal (`Start-Service DpiBypass`). If it stops immediately, run `%ProgramFiles%\DpiBypass\dpi-service.exe verify` and `... console` in an Administrator terminal to see the error. |
| "WinDivert integrity check failed" | `WinDivert.dll` or `WinDivert64.sys` is missing or modified. Reinstall from an intact package; rebuild with `scripts\build.ps1` if you changed the vendor files. |
| Bypass on but nothing changes | 1) Is the site in Included domains (or the list empty)? 2) Is QUIC blocked or the browser forced to TCP (Chrome/Edge disable HTTP/3 in `chrome://flags`, or it falls back automatically when UDP/443 is dropped)? 3) Look at the log: "flows excluded" means the domain matched an exclusion; no "desync" lines means the engine is not seeing the ClientHello — often a browser using a proxy/VPN extension, or the browser's own DoH/ECH. 4) Click Diagnose. |
| Diagnose says DNS tampering | Enable "Use DNS over HTTPS". If the browser has its own secure DNS setting, set it to a working resolver or off; the browser will use its own resolver, not Windows', so our interception does not apply to it. |
| Diagnose says IP-level blocking | Nothing in this tool can help; the IP is blocked. Try a different address family (IPv6 vs IPv4) or a different route. |
| Only one strategy works | Run Auto-tune. Strategies that work on one ISP often fail on another. |
| HTTPS sites work, HTTP doesn't (or vice versa) | `http_variant_split` and `full_combo` cover plain HTTP; TLS strategies cover HTTPS. Most sites redirect HTTP to HTTPS. |
| Sites load slowly or some requests time out | The hold timer waits up to 250 ms for a segmented ClientHello to complete. Lower `hold_timeout_ms` in config.json (min 50) or use a strategy that does not hold. |
| Reset on some sites with "fake" strategies | Try `fake_ttl_disorder`, `split_sni_disorder` or `record_frag_split`; some filters inspect TTL or checksums themselves. |
| Login pages / banks break | Put them in Excluded domains. Captive portals also belong there. |
| Games / anti-cheat / other VPNs misbehave | Stop the bypass while playing; do not stack it with another packet filter. |
| Service won't start after update | Reinstall with `install.ps1`; check Windows Event Viewer → System for `DpiBypass` errors and the local log in `%ProgramData%\DpiBypass`. |
| Everything is blocked after a crash | It should not happen: closing the WinDivert handle releases queued packets. If an old orphaned `dpi-service.exe` still holds the handle, end it (Task Manager) or reboot; deleting the `WinDivert` driver service (see uninstall.ps1) and reinstalling also resets the driver. |
| Antivirus blocks installation or removes files | See "Antivirus warnings". Verify hashes; add an exclusion for the install folder if you trust the build. |

## Limitations

- **Not anonymity, not encryption, not a VPN.** Your IP address is visible to
  every service you connect to exactly as before.
- **IP-level blocking cannot be bypassed here.** If the destination address is
  dropped or null-routed, changing the shape of your packets does nothing.
- **SNI-based filtering is what the strategies defeat.** If the network
  fingerprints something other than the ClientHello (per-IP throttling, IP
  blocks, RST based on destination address), results vary. That is why
  Diagnostics distinguishes the cases and Auto-tune exists.
- **Encrypted ClientHello (ECH)** removes the plaintext SNI, which usually
  helps against SNI filtering; but it also removes the SNI our strategies split,
  and a network that blocks the whole category still has to be handled by other
  means. ECH is not implemented here.
- **Browser DNS over HTTPS** (Chrome, Edge, Firefox "secure DNS") resolves
  names inside the browser and bypasses our DNS interception. The DoH option
  here only covers DNS queries that Windows sends in cleartext to port 53.
- **QUIC/HTTP-3:** blocking UDP/443 forces TCP; TCP strategies then apply. The
  engine does not desynchronise QUIC itself.
- **IPv6** is parsed, segmented and re-injected like IPv4, but many providers
  that filter IPv4 do so more thoroughly on IPv6 or block it separately; check
  Diagnose.
- **TLS record fragmentation** is done in-band (no local proxy): the captured
  first payload is re-cut at TLS record header / mid-record positions and each
  piece is sent as its own TCP segment with the sequence number matching its
  offset. The total byte count never changes, so following segments stay in
  order. A server or middlebox that insists on one uninterrupted TLS record may
  still refuse this; Auto-tune will rank it lower.
- **Middleboxes that drop out-of-order or overlapping traffic**, and some
  enterprise firewalls, can make the disorder and decoy strategies fail.
- **Windows' own TCP stack still sees the capture point before the NIC.**
  Receive-side offloads (RSC/LSO) do not matter here because only outbound
  packets are modified, but IPsec/third-party filter drivers stacked with
  WinDivert can cause injection failures (logged as "inject failed").
- **Only x64 Windows 10/11.** No ARM64 build; no 32-bit Windows.
- **One active profile at a time.** Per-network profiles are stored but the
  active one is chosen by the last Auto-tune for the current network (or the
  one you pick in the Strategy box).

## Performance

The packet path does almost nothing to traffic it is not changing:
outbound packets on flows that were already decided (the vast majority on a
real machine) are parsed and passed straight through without allocation.
`cargo run --release -p dpi-sim --example hotpath` measures this offline; on
the 2 vCPU Linux build VM it reports ~45 ns per established packet (through
the allocation-free `handle_into` the service uses) and ~1.9 µs per new flow
whose ClientHello is collected and split. The engine's buffers are bounded
(`max_flows`, `max_hold_segments`, `InjectionTracker` 4096 entries, DoH cache
`doh.cache_entries`, 64 parked DoH queries); an injected packet is recognised
by a cheap location key first and only then by its full canonical fingerprint,
so the per-packet cost does not grow with the size of the packet for traffic
that is merely passing through. DNS over HTTPS is resolved on worker threads,
so a slow DoH server never delays other traffic.

## Testing — what was actually verified, and what was not

Ran on the build machine (Linux, Rust toolchain, this repository) and in
GitHub Actions (`.github/workflows/ci.yml`: the Linux job runs the same host
tests plus the hot-path benchmark; the `windows-latest` MSVC job runs
`cargo test --workspace`, `scripts/build.ps1`, and a `dpi-service version` /
`dpi-service verify` smoke test, and uploads `DpiBypass-0.2.0-win64.zip`):

| Suite | Result |
|---|---|
| `cargo test --workspace` — `dpi-core` unit tests (parsers: IPv4/IPv6/TCP/UDP, TLS ClientHello incl. multi-segment and mid-SNI splits, HTTP Host parsing and variants, DNS parsing and DoH adaption, strategy planner, engine flows/holds/eviction/injection tracker, packed flow key, keyed hasher, streaming fingerprint vs reference, word-wise checksum vs byte-wise reference, golden decoy ClientHello, rules, auto-tune ranking, diagnostics classification, IPC framing) | 52 passed |
| `dpi-core` malformed-input suite (`tests/malformed.rs`: random and bit-flipped packets, truncated headers, hostile option lengths, bogus DNS pointers, oversized SNI, HTTP smuggling shapes) | 10 passed |
| `dpi-service` unit tests (runner pipeline, DoH interception + cache + fallback, a DoH lookup that never blocks other packets, coalesced retransmissions, bounded pending table, timeout fallback, release on shutdown, end-to-end bypass against the simulated DPI filter, control plane: status/start/stop/config persistence, Auto-tune ranking and profile saving, diagnostics with the bypass, log tail/clear, domain input cleanup, config store, logger rotation, DoH URL parsing, TCP/TLS/QUIC probe helpers) | 27 passed |
| `dpi-gui` unit tests (domain list cleanup, form↔config mapping, status text, log follower) | 6 passed |
| `dpi-sim` integration tests (16) — simulated filter (SNI match, split ClientHello across segments, RST injection, QUIC drop, TTL expiry, bad checksum) driving a simulated TCP/TLS server through every strategy | 16 passed |
| `cargo check --target x86_64-pc-windows-gnu -p dpi-service -p dpi-gui` | compiles (type-checks the Windows-only code) |
| `cargo run --release -p dpi-sim --example hotpath` — per-packet cost of the engine on this machine | established (passed-through) packets: ~45 ns/packet via `handle_into` (~65 ns through the allocating `handle` wrapper); new flow with ClientHello: ~1.9 µs/flow |

**Not verified here — needs a real Windows machine and a real filtered network:**

- Running the Windows binaries on a real Windows machine: the GitHub Actions
  MSVC job compiles, links, runs the full test suite, packages the zip and
  runs `dpi-service version` / `dpi-service verify`, but it does not start the
  service, load the WinDivert driver (no kernel driver install on a hosted
  runner) or open the GUI. The WinDivert FFI calls (`WinDivertRecvEx`
  overlapped use, `WinDivertSend` address flags), the WinHTTP DoH call, the
  SCM registration, the named-pipe DACL and the Win32 GUI have been compiled
  and linked but **not executed**.
- `install.ps1` / `uninstall.ps1` have not been run on a real machine
  (`build.ps1` is exercised by CI, though without `-SkipTests` only the
  packaging path is used there).
- Fuzz targets have not been executed here (`cargo fuzz run <target>` needs a
  nightly toolchain and a supported host); they compile as fuzz targets but the
  fuzz campaigns are unrun.
- Real filtering behaviour on Irancell with `youtube.com` and `x.com`. There is
  no substitute for running **Diagnose** and **Auto-tune** on your line with
  the service running: the provider's filter decides which of the 12 strategies
  succeeds, and the ranking is saved as your network profile.
- Antivirus false positives and SmartScreen prompts for these exact binaries.

## Third-party software

WinDivert 2.2.2-A, Copyright (c) 2018 Basil Forrester, GNU LGPL v3 — see
`THIRD_PARTY_NOTICES.md` and `vendor/windivert/`. This project's own code is
provided under the MIT license (`LICENSE`).
