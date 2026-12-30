//! The capture → engine → re-inject pipeline. Platform-independent: the
//! Windows binary plugs in a WinDivert `PacketIo`; tests plug in a mock.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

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
    entries: std::collections::HashMap<(String, u16), CacheEntry>,
    cap: usize,
}

impl DohCache {
    pub fn new(cap: usize) -> Self {
        Self { entries: std::collections::HashMap::new(), cap: cap.clamp(16, 2048) }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    fn get(&mut self, key: &(String, u16), now_ms: u64) -> Option<Vec<std::net::IpAddr>> {
        let e = self.entries.get(key)?;
        let fresh = now_ms.saturating_sub(e.stored_at_ms) < (e.min_ttl as u64).saturating_mul(1000);
        if !fresh {
            self.entries.remove(key);
            return None;
        }
        Some(e.ips.clone())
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
}

impl<'a> Runner<'a> {
    pub fn new(io: &'a mut dyn PacketIo, shared: Arc<Mutex<Shared>>, resolver: Arc<dyn DohResolver>, stop: Arc<AtomicBool>) -> Self {
        let cap = shared.lock().unwrap_or_else(|e| e.into_inner()).config.doh.cache_entries;
        Self { io, shared, resolver, stop, cache: DohCache::new(cap), inst_buf: Vec::with_capacity(4) }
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
                    // Timers: flush held segments whose timeout expired.
                    let tick_packets = {
                        let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                        let now = guard.now_ms();
                        let inst = guard.engine.tick(now);
                        let events = guard.engine.take_events();
                        Self::log_events(&mut guard, &events);
                        inst
                    };
                    self.execute(&tick_packets, None);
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
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
    }

    /// Process one captured outbound packet.
    pub fn process(&mut self, raw: &[u8]) {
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
        self.execute(&instructions, Some(raw));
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

    fn execute(&mut self, instructions: &[Instruction], original: Option<&[u8]>) {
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
                    if let Err(e) = self.io.send(&bytes, true) {
                        self.note_error(&format!("inject failed: {e}"));
                    }
                }
                Instruction::DohQuery { wire_query, original_packet } => {
                    // DoH is a rare path; owning copies keep `execute` borrow-free.
                    self.handle_doh(wire_query.clone(), original_packet.clone());
                }
            }
        }
    }

    fn handle_doh(&mut self, wire_query: Vec<u8>, original_packet: Vec<u8>) {
        let now_ms = self.shared.lock().unwrap_or_else(|e| e.into_inner()).now_ms();
        let Ok(query) = dns::parse_query(&wire_query) else {
            let _ = self.io.send(&original_packet, true);
            return;
        };
        let key = (query.qname.clone(), query.qtype);
        // Cache hit: answer immediately from our own valid answer.
        if let Some(ips) = self.cache.get(&key, now_ms) {
            let payload = dns::build_response(&wire_query, &query, &ips, 60);
            if let Some(reply) = build_reply(&original_packet, &payload) {
                let _ = self.io.send(&reply, false);
                return;
            }
        }
        match self.resolver.post(&wire_query) {
            Ok(doh_wire) => {
                if let Ok(resp) = dns::parse_response(&doh_wire) {
                    if resp.rcode == 0 && !resp.ips.is_empty() && (query.qtype == dns::TYPE_A || query.qtype == dns::TYPE_AAAA) {
                        self.cache.put(key, resp.ips.clone(), resp.min_ttl, now_ms);
                    }
                }
                match dns::adapt_doh_response(&wire_query, &query, &doh_wire) {
                    Some(payload) => {
                        let payload = pad_dns_payload(&wire_query, payload);
                        if let Some(reply) = build_reply(&original_packet, &payload) {
                            let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                            guard.doh_ok += 1;
                            let _ = &mut guard;
                            drop(guard);
                            match self.io.send(&reply, false) {
                                Ok(()) => return,
                                Err(e) => self.note_error(&format!("DoH reply inject failed: {e}")),
                            }
                        }
                    }
                    None => {}
                }
            }
            Err(e) => {
                let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                guard.doh_failed += 1;
                guard.log.warn(&format!("DoH failed ({}): {e}", query.qname_for_log(&guard.config)));
            }
        }
        // Fallback: let the query continue to the system resolver untouched.
        let _ = self.io.send(&original_packet, true);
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

/// Preserve the query's EDNS UDP payload size hint: if the client included an
/// OPT record, DNS servers may send larger answers; otherwise responses are
/// capped at 512 bytes. We always stay within 512 (answers are compact) so
/// no padding is needed; kept as a hook for clarity.
fn pad_dns_payload(_query: &[u8], payload: Vec<u8>) -> Vec<u8> {
    payload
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
        let mut cfg = Config::default();
        cfg.include_domains = include.iter().map(|s| s.to_string()).collect();
        cfg.doh.enabled = doh;
        cfg.strategy = autotune::find_preset("fake_ttl_split").unwrap();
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
}
