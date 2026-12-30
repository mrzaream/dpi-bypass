//! The capture → engine → re-inject pipeline. Platform-independent: the
//! Windows binary plugs in a WinDivert `PacketIo`; tests plug in a mock.
//!
//! DNS over HTTPS never runs on the capture thread. A `DohQuery` instruction
//! parks the original query in a small bounded table and hands the lookup to a
//! worker; the capture loop keeps draining packets and delivers the answer
//! (or forwards the untouched original) when the worker reports back. A slow
//! or blocked DoH server therefore costs nothing but DNS latency.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dpi_core::engine::{Engine, EngineEvent, EngineEventKind, EngineStats, Instruction};
use dpi_core::{dns, packet, Config};

use crate::doh::DohResolver;
use crate::logger::Logger;

/// Where captured packets come from and where injected packets go.
pub trait PacketIo: Send {
    /// Wait up to `wait_ms` for the next outbound packet. Returns the packet
    /// length written into `buf`, or None on timeout / stop.
    fn recv(&mut self, buf: &mut [u8], wait_ms: u32) -> Result<Option<usize>, String>;
    /// Inject a packet. `outbound = true` sends it towards the network,
    /// `outbound = false` sends it towards the local host (DNS replies).
    fn send(&mut self, packet: &[u8], outbound: bool) -> Result<(), String>;
}

/// State shared between the capture thread and the control plane.
pub struct Shared {
    pub engine: Engine,
    pub config: Config,
    pub log: Arc<Logger>,
    pub network_id: String,
    pub started: Instant,
    pub last_error: Option<String>,
    /// True when the engine is engaged (one-click start). When false every
    /// captured packet is passed through and the engine is suspended.
    pub running: bool,
    pub windivert_version: String,
    pub doh_ok: u64,
    pub doh_failed: u64,
    /// Set while Auto-tune or diagnostics run so Status can report it.
    pub busy: Option<String>,
}

impl Shared {
    pub fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    pub fn stats_snapshot(&self) -> EngineStats {
        self.engine.stats().clone()
    }

    pub fn set_running(&mut self, on: bool) {
        self.running = on;
        self.engine.set_suspended(!on);
    }
}

// ---------------------------------------------------------------------------
// DoH answer cache (bounded, TTL aware)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CacheEntry {
    ips: Vec<std::net::IpAddr>,
    min_ttl: u32,
    stored_at_ms: u64,
}

pub struct DohCache {
    entries: HashMap<(String, u16), CacheEntry>,
    cap: usize,
}

impl DohCache {
    pub fn new(cap: usize) -> Self {
        Self { entries: HashMap::new(), cap: cap.clamp(16, 2048) }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn get(&mut self, key: &(String, u16), now_ms: u64) -> Option<Vec<std::net::IpAddr>> {
        let fresh = {
            let e = self.entries.get(key)?;
            now_ms.saturating_sub(e.stored_at_ms) < (e.min_ttl as u64).saturating_mul(1000)
        };
        if !fresh {
            self.entries.remove(key);
            return None;
        }
        Some(self.entries.get(key)?.ips.clone())
    }

    fn put(&mut self, key: (String, u16), ips: Vec<std::net::IpAddr>, min_ttl: u32, now_ms: u64) {
        if self.entries.len() >= self.cap && !self.entries.contains_key(&key) {
            // Evict an arbitrary entry (bounded memory, simple and cheap).
            if let Some(k) = self.entries.keys().next().cloned() {
                self.entries.remove(&k);
            }
        }
        self.entries.insert(key, CacheEntry { ips, min_ttl: min_ttl.clamp(30, 300), stored_at_ms: now_ms });
    }
}

// ---------------------------------------------------------------------------
// Asynchronous DoH resolution
// ---------------------------------------------------------------------------

/// Worker threads resolving DNS queries over DoH. More than one so that a slow
/// answer for one name does not serialise every other lookup behind it.
const DOH_WORKERS: usize = 3;
/// Queries in flight at once. Beyond this the original query is forwarded to
/// the system resolver untouched rather than being held.
const MAX_PENDING_DOH: usize = 64;
/// Identical retransmissions of one in-flight query that are answered by the
/// same DoH result.
const MAX_COALESCED_PER_QUERY: usize = 4;
/// Extra time a query may wait past the resolver's own timeout before the
/// original is released to the system resolver.
type DohKey = (String, u16);
type DohJob = (DohKey, Vec<u8>);
type DohJobQueue = Arc<Mutex<Receiver<DohJob>>>;
/// Expiry grace; a field so tests can shorten it.
const DOH_EXPIRY_GRACE_MS: u64 = 1500;
type DohResult = (DohKey, Result<Vec<u8>, String>);

/// A DNS query (or several identical ones) waiting for its DoH answer.
struct PendingDoh {
    /// `(wire query sent to DoH, original packet to answer or forward)`.
    queries: Vec<(Vec<u8>, Vec<u8>)>,
    /// Parsed form of the first wire query (all of them share it).
    query: dns::DnsQuery,
    timeout_ms: u64,
    queued_at: Instant,
}

impl PendingDoh {
    fn expired(&self, now: Instant, grace_ms: u64) -> bool {
        now.duration_since(self.queued_at) >= Duration::from_millis(self.timeout_ms + grace_ms)
    }
}

/// Spawn the worker pool. Workers exit when every sender is dropped.
fn spawn_doh_workers(
    resolver: Arc<dyn DohResolver>,
    jobs: DohJobQueue,
    results: Sender<DohResult>,
) {
    for _ in 0..DOH_WORKERS {
        let resolver = Arc::clone(&resolver);
        let jobs = Arc::clone(&jobs);
        let results = results.clone();
        std::thread::Builder::new()
            .name("doh-worker".into())
            .spawn(move || loop {
                let job = {
                    // Lock only for the `recv`; it is released as soon as a job
                    // is taken so the other workers can pick up the next one.
                    match jobs.lock().unwrap_or_else(|e| e.into_inner()).recv() {
                        Ok(job) => job,
                        Err(_) => return,
                    }
                };
                let (key, wire) = job;
                let result = resolver.post(&wire).map_err(|e| e.to_string());
                if results.send((key, result)).is_err() {
                    return;
                }
            })
            .expect("failed to spawn DoH worker thread");
    }
}

// ---------------------------------------------------------------------------
// Pipeline
// ---------------------------------------------------------------------------

/// Maximum size of a captured packet we accept (bounded).
pub const MAX_PACKET: usize = 0xFFFF;

pub struct Runner<'a> {
    pub io: &'a mut dyn PacketIo,
    pub shared: Arc<Mutex<Shared>>,
    pub resolver: Arc<dyn DohResolver>,
    pub stop: Arc<AtomicBool>,
    pub cache: DohCache,
    /// Reused instruction buffer: avoids a heap allocation per captured packet.
    inst_buf: Vec<Instruction>,
    doh_jobs: Sender<(DohKey, Vec<u8>)>,
    doh_results: Receiver<DohResult>,
    pending: HashMap<DohKey, PendingDoh>,
    expiry_grace_ms: u64,
}

impl<'a> Runner<'a> {
    pub fn new(io: &'a mut dyn PacketIo, shared: Arc<Mutex<Shared>>, resolver: Arc<dyn DohResolver>, stop: Arc<AtomicBool>) -> Self {
        let cap = shared.lock().unwrap_or_else(|e| e.into_inner()).config.doh.cache_entries;
        let (job_tx, job_rx) = channel::<DohJob>();
        let (result_tx, result_rx) = channel::<DohResult>();
        spawn_doh_workers(Arc::clone(&resolver), Arc::new(Mutex::new(job_rx)), result_tx);
        Self {
            io,
            shared,
            resolver,
            stop,
            cache: DohCache::new(cap),
            inst_buf: Vec::with_capacity(4),
            doh_jobs: job_tx,
            doh_results: result_rx,
            pending: HashMap::new(),
            expiry_grace_ms: DOH_EXPIRY_GRACE_MS,
        }
    }

    /// Number of DNS queries currently waiting for a DoH answer.
    pub fn pending_doh(&self) -> usize {
        self.pending.len()
    }

    /// Run until `stop` is set or the IO backend fails fatally.
    pub fn run_forever(&mut self) {
        let mut buf = vec![0u8; MAX_PACKET];
        let mut consecutive_errors = 0u32;
        while !self.stop.load(Ordering::Relaxed) {
            match self.io.recv(&mut buf, 40) {
                Ok(Some(len)) => {
                    consecutive_errors = 0;
                    self.process(&buf[..len]);
                }
                Ok(None) => {
                    consecutive_errors = 0;
                    // Timers: flush held segments whose timeout expired, and
                    // deliver DoH answers that arrived meanwhile.
                    self.poll_doh();
                    let mut tick_packets = {
                        let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                        let now = guard.now_ms();
                        let inst = guard.engine.tick(now);
                        let events = guard.engine.take_events();
                        Self::log_events(&mut guard, &events);
                        inst
                    };
                    self.execute(&mut tick_packets, None);
                }
                Err(e) => {
                    consecutive_errors += 1;
                    {
                        let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                        guard.last_error = Some(e.clone());
                        guard.log.error(&format!("capture error: {e}"));
                    }
                    if consecutive_errors >= 20 {
                        // Backend is dead (driver unloaded, handle invalid...).
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        // The handle is about to close; a query still parked here was never
        // re-injected, so let it continue to the system resolver untouched.
        self.release_pending_doh();
    }

    /// Process one captured outbound packet.
    pub fn process(&mut self, raw: &[u8]) {
        self.poll_doh();
        let mut instructions = std::mem::take(&mut self.inst_buf);
        instructions.clear();
        {
            // One lock acquisition per packet: handle, collect events and log
            // them before releasing, instead of locking twice.
            let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            let now = guard.now_ms();
            guard.engine.handle_into(raw, now, &mut instructions);
            let events = guard.engine.take_events();
            if !events.is_empty() {
                Self::log_events(&mut guard, &events);
            }
        }
        self.execute(&mut instructions, Some(raw));
        instructions.clear();
        self.inst_buf = instructions;
    }

    fn log_events(shared: &mut Shared, events: &[EngineEvent]) {
        for ev in events {
            let kind = match ev.kind {
                EngineEventKind::FlowDesynced => "desync",
                EngineEventKind::FlowExcluded => "excluded",
                EngineEventKind::FlowPassedUnknown => "passthrough",
                EngineEventKind::FlowEvicted => "evicted",
                EngineEventKind::HoldFlushed => "flushed",
                EngineEventKind::QuicDropped => "quic-drop",
                EngineEventKind::DohIntercepted => "doh",
                EngineEventKind::InjectedSeen => "injected-recapture",
            };
            // `domain` is only present when the user enabled domain logging.
            let msg = match &ev.domain {
                Some(d) => format!("{kind}: {d} — {}", ev.detail),
                None => format!("{kind}: {}", ev.detail),
            };
            shared.log.info(&msg);
        }
    }

    /// Execute instructions. Buffers owned by the instructions are moved out
    /// (never copied) before the instruction vector is reused.
    fn execute(&mut self, instructions: &mut [Instruction], original: Option<&[u8]>) {
        for inst in instructions {
            match inst {
                Instruction::PassOriginal => {
                    if let Some(raw) = original {
                        if let Err(e) = self.io.send(raw, true) {
                            self.note_error(&format!("re-inject failed: {e}"));
                        }
                    }
                }
                Instruction::Drop => {}
                Instruction::Send { bytes, .. } => {
                    if let Err(e) = self.io.send(bytes, true) {
                        self.note_error(&format!("inject failed: {e}"));
                    }
                }
                Instruction::DohQuery { wire_query, original_packet } => {
                    let wire = std::mem::take(wire_query);
                    let original = std::mem::take(original_packet);
                    self.enqueue_doh(wire, original);
                }
            }
        }
    }

    // -------------------------------------------------------------------
    // DoH
    // -------------------------------------------------------------------

    /// Take ownership of a DNS query intercepted by the engine. A cached
    /// answer is injected at once; otherwise the lookup goes to the workers
    /// and the original packet is parked until the answer (or a failure)
    /// arrives. Nothing here waits on the network.
    fn enqueue_doh(&mut self, wire_query: Vec<u8>, original_packet: Vec<u8>) {
        let now_ms = self.shared.lock().unwrap_or_else(|e| e.into_inner()).now_ms();
        let Ok(query) = dns::parse_query(&wire_query) else {
            self.forward_original(&original_packet);
            return;
        };
        let key: DohKey = (query.qname.clone(), query.qtype);
        // Cache hit: answer immediately from our own valid answer.
        if let Some(ips) = self.cache.get(&key, now_ms) {
            let payload = dns::build_response(&wire_query, &query, &ips, 60);
            if let Some(reply) = build_reply(&original_packet, &payload) {
                if self.send_reply(&reply) {
                    return;
                }
                // Reply could not be injected: fall through to the normal path.
            }
        }

        // Identical query already in flight (a client retransmission): answer
        // both from the same DoH result instead of resolving twice.
        if let Some(pending) = self.pending.get_mut(&key) {
            if pending.queries.len() < MAX_COALESCED_PER_QUERY {
                pending.queries.push((wire_query, original_packet));
                return;
            }
            self.forward_original(&original_packet);
            return;
        }
        if self.pending.len() >= MAX_PENDING_DOH {
            // Saturated: do not hold more queries back, let them through.
            self.forward_original(&original_packet);
            return;
        }
        let timeout_ms = self.shared.lock().unwrap_or_else(|e| e.into_inner()).config.doh.timeout_ms as u64;
        let job = (key.clone(), wire_query.clone());
        if self.doh_jobs.send(job).is_err() {
            // Workers are gone (only after the runner is being torn down).
            self.forward_original(&original_packet);
            return;
        }
        self.pending.insert(
            key,
            PendingDoh { queries: vec![(wire_query, original_packet)], query, timeout_ms, queued_at: Instant::now() },
        );
    }

    /// Deliver finished DoH answers and release queries that have waited too
    /// long. Called before every packet and on every capture timeout, so it
    /// must be cheap when nothing is pending.
    fn poll_doh(&mut self) {
        if self.pending.is_empty() {
            // Still drain in case a late result for an expired query arrived.
            while self.doh_results.try_recv().is_ok() {}
            return;
        }
        loop {
            match self.doh_results.try_recv() {
                Ok((key, result)) => {
                    if let Some(pending) = self.pending.remove(&key) {
                        self.finish_doh(pending, result);
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break,
            }
        }
        let now = Instant::now();
        let grace = self.expiry_grace_ms;
        let expired: Vec<DohKey> = self.pending.iter().filter(|(_, p)| p.expired(now, grace)).map(|(k, _)| k.clone()).collect();
        for key in expired {
            if let Some(pending) = self.pending.remove(&key) {
                self.expire_doh(pending);
            }
        }
    }

    fn finish_doh(&mut self, pending: PendingDoh, result: Result<Vec<u8>, String>) {
        let now_ms = self.shared.lock().unwrap_or_else(|e| e.into_inner()).now_ms();
        match result {
            Ok(doh_wire) => {
                if let Ok(resp) = dns::parse_response(&doh_wire) {
                    if resp.rcode == 0 && !resp.ips.is_empty() && (pending.query.qtype == dns::TYPE_A || pending.query.qtype == dns::TYPE_AAAA) {
                        self.cache.put((pending.query.qname.clone(), pending.query.qtype), resp.ips.clone(), resp.min_ttl, now_ms);
                    }
                }
                // One answer per parked copy: a coalesced retransmission can
                // carry another transaction id, so each is adapted separately.
                let mut replies: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(pending.queries.len());
                for (wire, original) in &pending.queries {
                    let Ok(query) = dns::parse_query(wire) else { continue };
                    if let Some(payload) = dns::adapt_doh_response(wire, &query, &doh_wire) {
                        if let Some(reply) = build_reply(original, &payload) {
                            replies.push((reply, original.clone()));
                        }
                    }
                }
                if replies.len() == pending.queries.len() && !replies.is_empty() {
                    let mut all_sent = true;
                    for (reply, _) in &replies {
                        all_sent &= self.send_reply(reply);
                    }
                    if all_sent {
                        self.shared.lock().unwrap_or_else(|e| e.into_inner()).doh_ok += pending.queries.len() as u64;
                        return;
                    }
                }
            }
            Err(e) => {
                let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                guard.doh_failed += pending.queries.len() as u64;
                guard.log.warn(&format!("DoH failed ({}): {e}", pending.query.qname_for_log(&guard.config)));
            }
        }
        // Fallback: let the queries continue to the system resolver untouched.
        for (_, original) in pending.queries {
            self.forward_original(&original);
        }
    }

    /// A query that waited past the resolver timeout: the answer will not
    /// come in time for the client, so release the original.
    fn expire_doh(&mut self, pending: PendingDoh) {
        {
            let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            guard.doh_failed += pending.queries.len() as u64;
            guard.log.warn(&format!("DoH timed out ({}): forwarding to the system resolver", pending.query.qname_for_log(&guard.config)));
        }
        for (_, original) in pending.queries {
            self.forward_original(&original);
        }
    }

    /// Shutdown path: nothing more can be injected after the handle closes.
    fn release_pending_doh(&mut self) {
        let pending = std::mem::take(&mut self.pending);
        let n = pending.values().map(|p| p.queries.len()).sum::<usize>();
        for p in pending.into_values() {
            for (_, original) in p.queries {
                self.forward_original(&original);
            }
        }
        if n > 0 {
            self.shared.lock().unwrap_or_else(|e| e.into_inner()).log.info(&format!("released {n} DNS query/queries still waiting for DoH"));
        }
    }

    /// Inject a synthesised DNS reply towards the client. On failure the
    /// caller falls back to forwarding the original query.
    fn send_reply(&mut self, reply: &[u8]) -> bool {
        match self.io.send(reply, false) {
            Ok(()) => true,
            Err(e) => {
                self.note_error(&format!("DoH reply inject failed: {e}"));
                false
            }
        }
    }

    fn forward_original(&mut self, original: &[u8]) {
        let _ = self.io.send(original, true);
    }

    /// Test and diagnostic helper: pump DoH results until none are pending
    /// or `timeout` elapses. Returns true when nothing is left pending.
    pub fn settle_doh(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            self.poll_doh();
            if self.pending.is_empty() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn note_error(&self, msg: &str) {
        let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        guard.last_error = Some(msg.to_string());
        guard.log.error(msg);
    }
}

fn build_reply(original_packet: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    let info = packet::parse_packet(original_packet).ok()?;
    packet::build_udp_reply(&info, original_packet, payload)
}

trait QnameForLog {
    fn qname_for_log(&self, cfg: &Config) -> String;
}

impl QnameForLog for dns::DnsQuery {
    fn qname_for_log(&self, cfg: &Config) -> String {
        if cfg.log_domains {
            self.qname.clone()
        } else {
            "(domain hidden)".into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicBool;

    use dpi_core::autotune;
    use dpi_sim::packet::{ipv4_udp, dns_query};

    #[derive(Clone, Default)]
    struct Recorder {
        out: Arc<Mutex<Vec<Vec<u8>>>>,
        inb: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    struct MockIo {
        queue: VecDeque<Vec<u8>>,
        rec: Recorder,
    }

    impl MockIo {
        fn new() -> (Self, Recorder) {
            let rec = Recorder::default();
            (Self { queue: VecDeque::new(), rec: rec.clone() }, rec)
        }
    }

    impl PacketIo for MockIo {
        fn recv(&mut self, buf: &mut [u8], _wait_ms: u32) -> Result<Option<usize>, String> {
            if let Some(p) = self.queue.front().cloned() {
                self.queue.pop_front();
                buf[..p.len()].copy_from_slice(&p);
                return Ok(Some(p.len()));
            }
            Ok(None)
        }
        fn send(&mut self, packet: &[u8], outbound: bool) -> Result<(), String> {
            if outbound {
                self.rec.out.lock().unwrap().push(packet.to_vec());
            } else {
                self.rec.inb.lock().unwrap().push(packet.to_vec());
            }
            Ok(())
        }
    }

    struct MockResolver {
        calls: std::sync::atomic::AtomicU32,
        answer: Result<Vec<u8>, String>,
    }

    impl DohResolver for MockResolver {
        fn post(&self, wire_query: &[u8]) -> Result<Vec<u8>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match &self.answer {
                Ok(v) => {
                    let mut r = v.clone();
                    // Echo the query ID like a real server.
                    r[0] = wire_query[0];
                    r[1] = wire_query[1];
                    Ok(r)
                }
                Err(e) => Err(e.clone()),
            }
        }
    }

    fn shared_with(include: &[&str], doh: bool) -> Arc<Mutex<Shared>> {
        let cfg = Config {
            include_domains: include.iter().map(|s| s.to_string()).collect(),
            doh: dpi_core::config::DohConfig { enabled: doh, ..Default::default() },
            strategy: autotune::find_preset("fake_ttl_split").unwrap(),
            ..Config::default()
        };
        let engine = Engine::new(&cfg);
        let log = Arc::new(Logger::memory());
        Arc::new(Mutex::new(Shared {
            engine,
            config: cfg,
            log,
            network_id: "test-net".into(),
            started: Instant::now(),
            last_error: None,
            running: true,
            windivert_version: "test".into(),
            doh_ok: 0,
            doh_failed: 0,
            busy: None,
        }))
    }

    fn doh_answer(domain: &str, ip: [u8; 4]) -> Vec<u8> {
        let q = dns::build_query(domain, dns::TYPE_A, 0x1111).unwrap();
        let parsed = dns::parse_query(&q).unwrap();
        dns::build_response(&q, &parsed, &[std::net::IpAddr::from(ip)], 120)
    }

    #[test]
    fn doh_query_gets_injected_reply_and_is_not_forwarded() {
        let shared = shared_with(&["youtube.com"], true);
        let answer = doh_answer("www.youtube.com", [142, 250, 185, 78]);
        let resolver = Arc::new(MockResolver { calls: 0.into(), answer: Ok(answer) });
        let (mut io, rec) = MockIo::new();
        let stop = Arc::new(AtomicBool::new(false));
        let query_pkt = ipv4_udp(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), 5333, 53, &dns_query("www.youtube.com", dns::TYPE_A));

        {
            let mut runner = Runner::new(&mut io, shared.clone(), resolver.clone(), stop.clone());
            runner.process(&query_pkt);
            // The lookup runs on a worker; wait for the answer to be delivered.
            assert!(runner.settle_doh(Duration::from_secs(5)));

            assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
            assert!(rec.out.lock().unwrap().is_empty(), "intercepted query must not be forwarded to the poisoned resolver");
            assert_eq!(rec.inb.lock().unwrap().len(), 1, "exactly one injected DNS reply");
            let reply = rec.inb.lock().unwrap()[0].clone();
            let info = packet::parse_packet(&reply).unwrap();
            assert_eq!(info.src_port, 53);
            assert_eq!(info.dst_port, 5333);
            let resp = dns::parse_response(info.payload(&reply)).unwrap();
            assert_eq!(resp.ips, vec![std::net::IpAddr::from([142, 250, 185, 78])]);
            assert_eq!(shared.lock().unwrap().doh_ok, 1);

            // Second identical query: served from cache, resolver not called again.
            runner.process(&query_pkt);
            assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
            assert_eq!(rec.inb.lock().unwrap().len(), 2);
            assert_eq!(runner.cache.len(), 1);
        }
        assert!(rec.out.lock().unwrap().is_empty());
    }

    #[test]
    fn doh_failure_falls_back_to_system_resolver() {
        let shared = shared_with(&["youtube.com"], true);
        let resolver = Arc::new(MockResolver { calls: 0.into(), answer: Err("timeout".into()) });
        let (mut io, rec) = MockIo::new();
        let stop = Arc::new(AtomicBool::new(false));
        let query_pkt = ipv4_udp(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), 5334, 53, &dns_query("www.youtube.com", dns::TYPE_A));
        {
            let mut runner = Runner::new(&mut io, shared.clone(), resolver.clone(), stop);
            runner.process(&query_pkt);
            assert!(runner.settle_doh(Duration::from_secs(5)));
        }
        assert_eq!(*rec.out.lock().unwrap(), vec![query_pkt], "failed DoH must forward the original query");
        assert!(rec.inb.lock().unwrap().is_empty());
        assert_eq!(shared.lock().unwrap().doh_failed, 1);
        // Domain should not be in the log line when log_domains is off.
        let tail = shared.lock().unwrap().log.tail(10).join("\n");
        assert!(!tail.contains("youtube"), "domain leaked into log: {tail}");
    }

    #[test]
    fn pipeline_bypasses_filter_with_ttl_decoy_and_preserves_stream() {
        // End-to-end: packets the runner emits go through the simulated filter
        // and server. (Runner processes one packet at a time; the harness
        // drains what it emitted after each one.)
        let shared = shared_with(&["youtube.com"], false);
        let (mut io, rec) = MockIo::new();
        let resolver = Arc::new(MockResolver { calls: 0.into(), answer: Err("x".into()) });
        let stop = Arc::new(AtomicBool::new(false));
        {
            let mut runner = Runner::new(&mut io, shared.clone(), resolver, stop);
            let mut filter = dpi_sim::DpiFilter::new(dpi_sim::FilterRule::default());
            let mut server = dpi_sim::TcpServer::new(5000);
            let hello = dpi_core::tls::build_client_hello("www.youtube.com", 42);

            let mut client = dpi_sim::Client::new(40001);
            let syn = client.syn();
            runner.process(&syn);
            let mut reset = false;
            for p in rec.out.lock().unwrap().drain(..) {
                let (pass, rst) = filter.inspect(&p);
                reset |= rst.is_some();
                if pass {
                    server.on_segment(&p);
                }
            }
            assert!(!reset);
            let data = client.data(&hello);
            runner.process(&data);
            for p in rec.out.lock().unwrap().drain(..) {
                let (pass, rst) = filter.inspect(&p);
                reset |= rst.is_some();
                if pass {
                    server.on_segment(&p);
                }
            }
            assert!(!reset, "decoy flow must not be reset");
            assert_eq!(server.received, hello);
            assert!(server.expired_ttl_drops >= 1);

            // A second, excluded domain is passed through untouched.
            let x = dpi_core::tls::build_client_hello("x.com", 43);
            let mut client2 = dpi_sim::Client::new(40002);
            let syn2 = client2.syn();
            runner.process(&syn2);
            rec.out.lock().unwrap().clear();
            let data2 = client2.data(&x);
            runner.process(&data2);
            assert_eq!(*rec.out.lock().unwrap(), vec![data2]);
        }
    }

    #[test]
    fn suspended_engine_passes_everything_through() {
        let shared = shared_with(&["youtube.com"], false);
        shared.lock().unwrap().set_running(false);
        let resolver = Arc::new(MockResolver { calls: 0.into(), answer: Err("x".into()) });
        let (mut io, rec) = MockIo::new();
        let stop = Arc::new(AtomicBool::new(false));
        {
            let mut runner = Runner::new(&mut io, shared, resolver, stop);
            let pkt = ipv4_udp(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), 5335, 53, &dns_query("www.youtube.com", dns::TYPE_A));
            runner.process(&pkt);
            assert_eq!(*rec.out.lock().unwrap(), vec![pkt]);
        }
    }

    #[test]
    fn cache_is_bounded() {
        let mut c = DohCache::new(16);
        for i in 0..100u16 {
            c.put((format!("d{i}.example"), dns::TYPE_A), vec![], 60, 1000);
        }
        assert_eq!(c.len(), 16);
    }

    /// A resolver that blocks until the test releases it, like a slow or
    /// unreachable DoH server.
    struct GatedResolver {
        calls: std::sync::atomic::AtomicU32,
        gate: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl DohResolver for GatedResolver {
        fn post(&self, wire_query: &[u8]) -> Result<Vec<u8>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            // One token per call; no token means "the server never answers".
            let _ = self.gate.lock().unwrap().recv_timeout(Duration::from_secs(10));
            let q = dns::parse_query(wire_query).unwrap();
            Ok(dns::build_response(wire_query, &q, &[std::net::IpAddr::from([142, 250, 185, 78])], 120))
        }
    }

    fn gated() -> (Arc<GatedResolver>, std::sync::mpsc::Sender<()>) {
        let (tx, rx) = std::sync::mpsc::channel();
        (Arc::new(GatedResolver { calls: 0.into(), gate: Mutex::new(rx) }), tx)
    }

    #[test]
    fn slow_doh_does_not_block_other_packets() {
        let shared = shared_with(&["youtube.com"], true);
        let (resolver, gate) = gated();
        let (mut io, rec) = MockIo::new();
        let stop = Arc::new(AtomicBool::new(false));
        let query_pkt = ipv4_udp(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), 5340, 53, &dns_query("www.youtube.com", dns::TYPE_A));
        {
            let mut runner = Runner::new(&mut io, shared.clone(), resolver.clone(), stop);
            runner.process(&query_pkt);
            assert_eq!(runner.pending_doh(), 1, "query is parked, not resolved inline");

            // While DoH is blocked, an unrelated TCP packet flows straight through.
            let syn = dpi_sim::packet::ipv4_tcp(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(142, 250, 185, 78), 40001, 443, 1000, 0, dpi_core::packet::TCP_SYN, &[]);
            runner.process(&syn);
            assert_eq!(*rec.out.lock().unwrap(), vec![syn.clone()], "TCP must not wait for DoH");
            assert!(rec.inb.lock().unwrap().is_empty(), "no DNS reply yet");
            assert!(!rec.out.lock().unwrap().contains(&query_pkt), "query must not leak to the system resolver while DoH is pending");

            // The server answers: exactly one reply, the query is never forwarded.
            let _ = gate.send(());
            assert!(runner.settle_doh(Duration::from_secs(5)));
            assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
            assert_eq!(rec.inb.lock().unwrap().len(), 1);
            assert_eq!(shared.lock().unwrap().doh_ok, 1);
            assert!(!rec.out.lock().unwrap().contains(&query_pkt));
        }
    }

    #[test]
    fn retransmissions_are_coalesced_into_one_lookup() {
        let shared = shared_with(&["youtube.com"], true);
        let (resolver, gate) = gated();
        let (mut io, rec) = MockIo::new();
        let stop = Arc::new(AtomicBool::new(false));
        // Same name and type, different source port: a client retransmission.
        let q1 = ipv4_udp(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), 5341, 53, &dns_query("www.youtube.com", dns::TYPE_A));
        let q2 = ipv4_udp(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), 5342, 53, &dns_query("www.youtube.com", dns::TYPE_A));
        {
            let mut runner = Runner::new(&mut io, shared.clone(), resolver.clone(), stop);
            runner.process(&q1);
            runner.process(&q2);
            assert_eq!(runner.pending_doh(), 1, "identical queries share one lookup");
            let _ = gate.send(());
            assert!(runner.settle_doh(Duration::from_secs(5)));
            assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
            // Each parked copy gets its own reply, addressed to its own socket.
            let replies = rec.inb.lock().unwrap().clone();
            assert_eq!(replies.len(), 2);
            let ports: Vec<u16> = replies.iter().map(|r| packet::parse_packet(r).unwrap().dst_port).collect();
            assert_eq!(ports, vec![5341, 5342]);
            assert!(rec.out.lock().unwrap().is_empty());
            assert_eq!(shared.lock().unwrap().doh_ok, 2);
        }
    }

    #[test]
    fn pending_doh_table_is_bounded() {
        let shared = shared_with(&["youtube.com"], true);
        let (resolver, gate) = gated();
        let (mut io, rec) = MockIo::new();
        let stop = Arc::new(AtomicBool::new(false));
        {
            let mut runner = Runner::new(&mut io, shared.clone(), resolver.clone(), stop);
            // One distinct name per query so each needs its own lookup.
            let mut overflow = Vec::new();
            for i in 0..(MAX_PENDING_DOH + 5) as u16 {
                let name = format!("h{i}.youtube.com");
                let q = ipv4_udp(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), 5350 + i, 53, &dns_query(&name, dns::TYPE_A));
                runner.process(&q);
                if i >= MAX_PENDING_DOH as u16 {
                    overflow.push(q);
                }
            }
            assert_eq!(runner.pending_doh(), MAX_PENDING_DOH);
            // Queries beyond the bound are never held back.
            assert_eq!(*rec.out.lock().unwrap(), overflow, "only the overflow is forwarded");
            for _ in 0..MAX_PENDING_DOH {
                let _ = gate.send(());
            }
            assert!(runner.settle_doh(Duration::from_secs(5)));
            assert_eq!(rec.inb.lock().unwrap().len(), MAX_PENDING_DOH);
            assert_eq!(*rec.out.lock().unwrap(), overflow);
        }
    }

    #[test]
    fn unanswered_doh_expires_and_forwards_the_original() {
        let cfg = Config {
            include_domains: vec!["youtube.com".into()],
            doh: dpi_core::config::DohConfig { enabled: true, timeout_ms: 50, ..Default::default() },
            ..Config::default()
        };
        let engine = Engine::new(&cfg);
        let shared = Arc::new(Mutex::new(Shared {
            engine,
            config: cfg,
            log: Arc::new(Logger::memory()),
            network_id: "test-net".into(),
            started: Instant::now(),
            last_error: None,
            running: true,
            windivert_version: "test".into(),
            doh_ok: 0,
            doh_failed: 0,
            busy: None,
        }));
        let (resolver, _gate_never_opened) = gated();
        let (mut io, rec) = MockIo::new();
        let stop = Arc::new(AtomicBool::new(false));
        let query_pkt = ipv4_udp(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), 5390, 53, &dns_query("www.youtube.com", dns::TYPE_A));
        {
            let mut runner = Runner::new(&mut io, shared.clone(), resolver, stop);
            runner.expiry_grace_ms = 20;
            runner.process(&query_pkt);
            assert_eq!(runner.pending_doh(), 1);
            let t0 = Instant::now();
            assert!(runner.settle_doh(Duration::from_secs(5)), "expired query must be released");
            assert!(t0.elapsed() < Duration::from_millis(2_000), "expiry must follow the configured timeout, not the resolver's");
            assert_eq!(*rec.out.lock().unwrap(), vec![query_pkt], "original released untouched");
            assert!(rec.inb.lock().unwrap().is_empty());
            assert_eq!(shared.lock().unwrap().doh_failed, 1);
        }
    }

    #[test]
    fn shutdown_releases_parked_queries() {
        let shared = shared_with(&["youtube.com"], true);
        let (resolver, _gate) = gated();
        let (mut io, rec) = MockIo::new();
        let stop = Arc::new(AtomicBool::new(false));
        let query_pkt = ipv4_udp(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), 5391, 53, &dns_query("www.youtube.com", dns::TYPE_A));
        {
            let mut runner = Runner::new(&mut io, shared.clone(), resolver, stop);
            runner.process(&query_pkt);
            assert_eq!(runner.pending_doh(), 1);
            runner.release_pending_doh();
            assert_eq!(runner.pending_doh(), 0);
            assert_eq!(*rec.out.lock().unwrap(), vec![query_pkt], "a parked query must not vanish with the handle");
        }
    }
}
