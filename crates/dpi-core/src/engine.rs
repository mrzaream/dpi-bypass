//! Stateful flow engine: decides which connections to touch, buffers until a
//! ClientHello / HTTP header block is complete (even across TCP segments),
//! applies the configured strategy to the first payload only, and keeps track
//! of packets it injected to avoid ever processing them twice.
//!
//! The engine is platform independent and deterministic: it takes raw packet
//! bytes plus a millisecond timestamp and returns instructions the Windows
//! service executes with WinDivert.
//!
//! Hot-path notes:
//! - A packet on an already-decided flow costs one header parse, one tracker
//!   lookup and one flow-table lookup, and allocates nothing.
//! - The flow table is keyed by a packed, `Copy` 5-tuple hashed with a seeded
//!   word hasher (see [`WordBuild`]) instead of SipHash over a nested tuple.
//! - A complete ClientHello is parsed once; its metadata is carried from the
//!   readiness check into the decision.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::Config;
use crate::dns;
use crate::http::{self, HttpRequestInfo};
use crate::packet::{self, normalize_packet, PacketInfo, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN};
use crate::rules::{normalize_host, DomainRules};
use crate::strategy::{self, PayloadContext, Strategy};
use crate::tls::{self, ClientHelloInfo};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Instruction {
    /// Reinject the captured packet byte-for-byte with its original address data.
    PassOriginal,
    /// Send a freshly built/modified packet. `bad_checksum` tells the service
    /// to mark the TCP checksum as invalid in the WinDivert address.
    Send { bytes: Vec<u8>, bad_checksum: bool },
    /// Drop the captured packet without sending anything.
    Drop,
    /// Resolve the query over DoH and synthesize an inbound reply. The service
    /// must also keep `original_packet` to fall back to if DoH fails.
    DohQuery { wire_query: Vec<u8>, original_packet: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEventKind {
    FlowDesynced,
    FlowExcluded,
    FlowPassedUnknown,
    HoldFlushed,
    QuicDropped,
    DohIntercepted,
    InjectedSeen,
    FlowEvicted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineEvent {
    pub kind: EngineEventKind,
    /// Present only when domain logging is enabled (or in tests that opt in).
    pub domain: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EngineStats {
    pub packets_seen: u64,
    pub packets_modified: u64,
    pub decoys_sent: u64,
    pub flows_total: u64,
    pub flows_desynced: u64,
    pub flows_excluded: u64,
    pub quic_dropped: u64,
    pub doh_queries: u64,
    pub hold_flushed: u64,
    pub injected_recaptures: u64,
    pub held_now: usize,
}

// ---------------------------------------------------------------------------
// Hashing for the engine's tables
// ---------------------------------------------------------------------------

/// Per-engine secret for [`WordBuild`]: clock, an ASLR-randomised address and
/// a counter. It only has to be unknown, not uniformly random.
fn fresh_seed() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let stack = &COUNTER as *const _ as u64;
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h = nanos ^ stack.rotate_left(17) ^ n.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h ^= h >> 31;
    h = h.wrapping_mul(0x736a_5c9b_4ea5_f1a3);
    h ^= h >> 32;
    h
}

/// Builder for the fast word hasher used by the engine's internal maps.
///
/// `RandomState` (SipHash) is the right default for maps with
/// attacker-influenced keys, but it cost more than everything else in the
/// per-packet path put together. Flow keys are influenced by network traffic,
/// so the hasher is still keyed: the *multiplier* is the per-engine secret.
/// Multiplication by an odd constant is a bijection, and every step is
/// `state = (rotl(state, 5) ^ word) * secret`, so two different key word
/// sequences collide only if their intermediate states do — and those cannot
/// be computed without the secret.
#[derive(Clone)]
struct WordBuild {
    seed: u64,
}

impl WordBuild {
    fn new() -> Self {
        Self { seed: fresh_seed() }
    }
}

impl BuildHasher for WordBuild {
    type Hasher = WordHasher;
    fn build_hasher(&self) -> WordHasher {
        WordHasher { state: self.seed ^ 0x243f_6a88_85a3_08d3, mul: self.seed | 1 }
    }
}

struct WordHasher {
    state: u64,
    mul: u64,
}

impl Hasher for WordHasher {
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.write_u64(i as u64);
    }
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.write_u64(i as u64);
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.write_u64(i as u64);
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.state = (self.state.rotate_left(5) ^ i).wrapping_mul(self.mul);
    }
    #[inline]
    fn write_u128(&mut self, i: u128) {
        self.write_u64(i as u64);
        self.write_u64((i >> 64) as u64);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.write_u64(i as u64);
    }
    fn write(&mut self, bytes: &[u8]) {
        let mut words = bytes.chunks_exact(8);
        for w in &mut words {
            self.write_u64(u64::from_ne_bytes(w.try_into().unwrap()));
        }
        for b in words.remainder() {
            self.write_u8(*b);
        }
    }
    fn finish(&self) -> u64 {
        // Final avalanche (murmur3 fmix64) so every bit is usable for buckets.
        let mut h = self.state;
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        h ^ (h >> 33)
    }
}

/// Hasher for keys that are already hash outputs (the tracker's location keys
/// and fingerprints): mixing them again would buy nothing.
#[derive(Clone, Default)]
struct IdentityBuild;

impl BuildHasher for IdentityBuild {
    type Hasher = IdentityHasher;
    fn build_hasher(&self) -> IdentityHasher {
        IdentityHasher(0)
    }
}

struct IdentityHasher(u64);

impl Hasher for IdentityHasher {
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
    #[inline]
    fn write_u128(&mut self, i: u128) {
        self.0 = (i as u64) ^ ((i >> 64) as u64);
    }
    fn write(&mut self, bytes: &[u8]) {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &b in bytes {
            h = (h ^ b as u64).wrapping_mul(0x100_0000_01b3);
        }
        self.0 = h;
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

/// Bounded set of fingerprints of packets we injected, used to recognise them
/// if WinDivert ever hands them back to us.
///
/// Lookups are two-level: a cheap 64-bit location key (addresses, ports, TCP
/// sequence, length, protocol) is checked first so ordinary traffic never pays
/// for hashing the whole packet. Only when the location matches is the full
/// 128-bit canonical fingerprint computed.
#[derive(Debug)]
pub struct InjectionTracker {
    order: VecDeque<(u64, u128)>,
    /// Live fingerprints per location key.
    locs: HashMap<u64, u32, IdentityBuild>,
    set: HashSet<u128, IdentityBuild>,
    cap: usize,
}

impl InjectionTracker {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(16);
        Self {
            order: VecDeque::with_capacity(cap.min(1024)),
            locs: HashMap::with_capacity_and_hasher(cap / 2, IdentityBuild),
            set: HashSet::with_capacity_and_hasher(cap, IdentityBuild),
            cap,
        }
    }
    pub fn register(&mut self, loc: u64, fp: u128) {
        if !self.set.insert(fp) {
            return;
        }
        self.order.push_back((loc, fp));
        *self.locs.entry(loc).or_insert(0) += 1;
        while self.set.len() > self.cap {
            match self.order.pop_front() {
                Some((old_loc, old_fp)) => {
                    if self.set.remove(&old_fp) {
                        self.dec_location(old_loc);
                    }
                }
                None => break,
            }
        }
    }
    #[inline]
    pub fn may_contain_location(&self, loc: u64) -> bool {
        self.locs.contains_key(&loc)
    }
    pub fn consume(&mut self, loc: u64, fp: u128) -> bool {
        let had = self.set.remove(&fp);
        if had {
            // Leave stale entries in `order`; they are skipped on eviction.
            self.dec_location(loc);
        }
        had
    }
    fn dec_location(&mut self, loc: u64) {
        if let Some(n) = self.locs.get_mut(&loc) {
            *n -= 1;
            if *n == 0 {
                self.locs.remove(&loc);
            }
        }
    }
    pub fn len(&self) -> usize {
        self.set.len()
    }
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Flow table
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ready {
    Wait,
    Decide,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    SynSeen,
    Collecting,
    Decided,
}

#[derive(Debug)]
struct HeldSeg {
    off: usize,
    /// Normalised copy of the original packet (valid checksums).
    raw: Vec<u8>,
    seq: u32,
    payload_len: usize,
    flags: u8,
    ttl: u8,
    packet_len: usize,
}

#[derive(Debug)]
struct Flow {
    created_ms: u64,
    last_ms: u64,
    phase: Phase,
    base_seq: Option<u32>,
    held: Vec<HeldSeg>,
}

impl Flow {
    fn new(now_ms: u64) -> Self {
        Self { created_ms: now_ms, last_ms: now_ms, phase: Phase::SynSeen, base_seq: None, held: Vec::new() }
    }
    fn midstream(now_ms: u64) -> Self {
        let mut f = Self::new(now_ms);
        f.phase = Phase::Collecting;
        f
    }
    /// Reassemble the contiguous prefix of the held segments.
    fn contiguous(&self) -> (Vec<u8>, usize) {
        let cap: usize = self.held.iter().map(|s| s.payload_len).sum();
        let mut out = Vec::with_capacity(cap);
        let mut end = 0usize;
        for seg in &self.held {
            if seg.off > end {
                break;
            }
            let seg_end = seg.off + seg.payload_len;
            if seg_end > end {
                let payload_start = seg.packet_len - seg.payload_len;
                let from = end - seg.off;
                out.extend_from_slice(&seg.raw[payload_start + from..payload_start + seg.payload_len]);
                end = seg_end;
            }
        }
        (out, end)
    }
}

/// Flow identifier: both addresses (IPv4 or IPv6), both ports and the
/// protocol, packed into three integers (40 bytes, `Copy`) so a lookup hashes
/// five machine words instead of a nested enum tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src: u128,
    dst: u128,
    /// `src_port << 48 | dst_port << 32 | is_ipv6 << 8 | protocol`
    tag: u64,
}

impl FlowKey {
    #[inline]
    fn new(info: &PacketInfo, protocol: u8) -> Self {
        let (src, dst, v6) = match (info.src, info.dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => (u32::from(s) as u128, u32::from(d) as u128, 0u64),
            (IpAddr::V6(s), IpAddr::V6(d)) => (u128::from_ne_bytes(s.octets()), u128::from_ne_bytes(d.octets()), 1 << 8),
            // Mixed address families cannot come out of the packet parser.
            _ => (0, 0, 0),
        };
        Self { src, dst, tag: (info.src_port as u64) << 48 | (info.dst_port as u64) << 32 | v6 | protocol as u64 }
    }
    #[inline]
    fn src_port(&self) -> u16 {
        (self.tag >> 48) as u16
    }
}

#[derive(Debug, Clone)]
pub struct TrialOverride {
    pub domain: String,
    /// Some(strategy): force this strategy for the domain. None: pass through
    /// the domain untouched (used for direct diagnostic probes).
    pub strategy: Option<Strategy>,
}

/// How often counters that would otherwise be logged per packet are reported
/// instead. The counters in [`EngineStats`] are always exact.
const AGGREGATE_INTERVAL_MS: u64 = 1000;

pub struct Engine {
    rules: DomainRules,
    strategy: Strategy,
    quic_block: bool,
    doh_enabled: bool,
    decoy_host: String,
    log_domains: bool,
    max_flows: usize,
    hold_timeout_ms: u64,
    max_hold_segments: usize,
    flows: HashMap<FlowKey, Flow, WordBuild>,
    order: VecDeque<FlowKey>,
    tracker: InjectionTracker,
    trial: Option<TrialOverride>,
    suspended: bool,
    stats: EngineStats,
    events: Vec<EngineEvent>,
    next_sweep_ms: u64,
    rng: u64,
    /// QUIC drops since the last `QuicDropped` event, and when that was sent.
    quic_unreported: u64,
    quic_reported_ms: u64,
    quic_last_dst: Option<IpAddr>,
    /// Excluded flows since the last aggregated `FlowExcluded` event.
    excluded_unreported: u64,
    excluded_reported_ms: u64,
    /// Optional hard override of include/exclude handling for tests.
    pub process_all_hosts: bool,
}

impl Engine {
    pub fn new(config: &Config) -> Self {
        let cfg = config.clone().sanitized();
        Self {
            rules: DomainRules::new(&cfg.include_domains, &cfg.exclude_domains),
            strategy: cfg.strategy.clone(),
            quic_block: cfg.quic_block,
            doh_enabled: cfg.doh.enabled,
            decoy_host: cfg.decoy_host.clone(),
            log_domains: cfg.log_domains,
            max_flows: cfg.max_flows,
            hold_timeout_ms: cfg.hold_timeout_ms,
            max_hold_segments: cfg.max_hold_segments,
            flows: HashMap::with_hasher(WordBuild::new()),
            order: VecDeque::new(),
            tracker: InjectionTracker::new(4096),
            trial: None,
            suspended: false,
            stats: EngineStats::default(),
            events: Vec::new(),
            next_sweep_ms: 0,
            rng: 0x243f6a8885a308d3,
            quic_unreported: 0,
            quic_reported_ms: 0,
            quic_last_dst: None,
            excluded_unreported: 0,
            excluded_reported_ms: 0,
            process_all_hosts: false,
        }
    }

    /// Apply new configuration to a running engine without dropping flows.
    pub fn apply_config(&mut self, config: &Config) {
        let cfg = config.clone().sanitized();
        self.rules = DomainRules::new(&cfg.include_domains, &cfg.exclude_domains);
        self.strategy = cfg.strategy.clone();
        self.quic_block = cfg.quic_block;
        self.doh_enabled = cfg.doh.enabled;
        self.decoy_host = cfg.decoy_host.clone();
        self.log_domains = cfg.log_domains;
        self.max_flows = cfg.max_flows;
        self.hold_timeout_ms = cfg.hold_timeout_ms;
        self.max_hold_segments = cfg.max_hold_segments;
    }

    pub fn set_trial(&mut self, trial: Option<TrialOverride>) {
        self.trial = trial;
    }

    pub fn trial(&self) -> Option<&TrialOverride> {
        self.trial.as_ref()
    }

    /// Suspend all processing (every packet passes through untouched). Used by
    /// the service while running direct (unfiltered) diagnostic probes.
    pub fn set_suspended(&mut self, suspended: bool) {
        self.suspended = suspended;
    }

    pub fn stats(&self) -> &EngineStats {
        &self.stats
    }

    pub fn active_flow_count(&self) -> usize {
        self.flows.len()
    }

    pub fn take_events(&mut self) -> Vec<EngineEvent> {
        std::mem::take(&mut self.events)
    }

    fn push_event(&mut self, kind: EngineEventKind, domain: Option<String>, detail: impl Into<String>) {
        // Domain names are only ever recorded when the user enabled domain logging.
        let domain = if self.log_domains { domain } else { None };
        if self.events.len() < 256 {
            self.events.push(EngineEvent { kind, domain, detail: detail.into() });
        }
    }

    fn log_domain(domain: Option<&str>) -> Option<String> {
        domain.map(|d| d.to_string())
    }

    fn next_rng(&mut self) -> u64 {
        self.rng = self.rng.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    /// Advance timers without a new packet (flushes expired holds). Returns
    /// any packets that must be sent to release held segments.
    pub fn tick(&mut self, now_ms: u64) -> Vec<Instruction> {
        let mut out = Vec::new();
        if now_ms >= self.next_sweep_ms {
            self.sweep(now_ms, &mut out);
            self.next_sweep_ms = now_ms + 40;
        }
        out
    }

    /// Process one captured outbound packet.
    pub fn handle(&mut self, raw: &[u8], now_ms: u64) -> Vec<Instruction> {
        let mut out = Vec::new();
        self.handle_into(raw, now_ms, &mut out);
        out
    }

    /// Same as [`Engine::handle`], appending to a caller-reused buffer so the
    /// per-packet hot path performs no heap allocation of its own.
    pub fn handle_into(&mut self, raw: &[u8], now_ms: u64, out: &mut Vec<Instruction>) {
        // 1. Sweep flows whose hold timeout expired.
        if now_ms >= self.next_sweep_ms {
            self.sweep(now_ms, out);
            self.next_sweep_ms = now_ms + 40;
        }

        if self.suspended {
            out.push(Instruction::PassOriginal);
            return;
        }

        let info = match packet::parse_packet(raw) {
            Ok(i) => i,
            Err(_) => {
                self.stats.packets_seen += 1;
                out.push(Instruction::PassOriginal);
                return;
            }
        };

        // 2. Never process a packet we injected ourselves. The location key
        // check is a few hash steps; the full-packet fingerprint is only
        // computed for packets whose location matches a registered one.
        if !self.tracker.is_empty() {
            let loc = packet::packet_location_key(&info);
            if self.tracker.may_contain_location(loc) {
                let fp = packet::canonical_fingerprint_with_info(raw, &info);
                if self.tracker.consume(loc, fp) {
                    self.stats.injected_recaptures += 1;
                    self.push_event(EngineEventKind::InjectedSeen, None, "injected packet re-captured");
                    out.push(Instruction::PassOriginal);
                    return;
                }
            }
        }

        self.stats.packets_seen += 1;
        match info.protocol {
            packet::IPPROTO_UDP => self.handle_udp(&info, raw, now_ms, out),
            packet::IPPROTO_TCP => self.handle_tcp(&info, raw, now_ms, out),
            _ => out.push(Instruction::PassOriginal),
        }
    }

    // -------------------------------------------------------------------
    // Aggregated events
    // -------------------------------------------------------------------

    /// Record a dropped QUIC packet. The first drop is logged at once;
    // afterwards at most one line per interval carries the count, so a
    /// browser's QUIC traffic cannot flood the log (every line is a flushed
    /// file write made while holding the service's shared lock).
    fn note_quic_drop(&mut self, info: &PacketInfo, now_ms: u64) {
        self.quic_unreported += 1;
        self.quic_last_dst = Some(info.dst);
        if self.quic_unreported == 1 || now_ms.saturating_sub(self.quic_reported_ms) >= AGGREGATE_INTERVAL_MS {
            self.flush_quic_events(now_ms);
        }
    }

    fn flush_quic_events(&mut self, now_ms: u64) {
        let n = std::mem::take(&mut self.quic_unreported);
        if n == 0 {
            return;
        }
        self.quic_reported_ms = now_ms;
        let detail = match self.quic_last_dst {
            Some(dst) if n == 1 => format!("dropped UDP/443 (QUIC) to {dst}"),
            Some(dst) => format!("dropped {n} UDP/443 (QUIC) packets since the last report (last to {dst})"),
            None => format!("dropped {n} UDP/443 (QUIC) packets since the last report"),
        };
        self.push_event(EngineEventKind::QuicDropped, None, detail);
    }

    /// With domain logging off, a per-flow "excluded" line carries no
    /// information; report a count per interval instead.
    fn note_excluded(&mut self, now_ms: u64) {
        self.excluded_unreported += 1;
        if self.excluded_unreported == 1 || now_ms.saturating_sub(self.excluded_reported_ms) >= AGGREGATE_INTERVAL_MS {
            self.flush_excluded_events(now_ms);
        }
    }

    fn flush_excluded_events(&mut self, now_ms: u64) {
        let n = std::mem::take(&mut self.excluded_unreported);
        if n == 0 {
            return;
        }
        self.excluded_reported_ms = now_ms;
        let detail = if n == 1 {
            "domain not included or no host".to_string()
        } else {
            format!("{n} connections left untouched since the last report (domain not included or no host)")
        };
        self.push_event(EngineEventKind::FlowExcluded, None, detail);
    }

    // -------------------------------------------------------------------
    // UDP / DNS / QUIC
    // -------------------------------------------------------------------

    fn handle_udp(&mut self, info: &PacketInfo, raw: &[u8], now_ms: u64, out: &mut Vec<Instruction>) {
        if info.fragmented {
            out.push(Instruction::PassOriginal);
            return;
        }
        if info.dst_port == 443 && self.quic_block {
            self.stats.quic_dropped += 1;
            self.note_quic_drop(info, now_ms);
            out.push(Instruction::Drop);
            return;
        }
        if info.dst_port == 53 && self.doh_enabled {
            let payload = info.payload(raw);
            if let Ok(q) = dns::parse_query(payload) {
                if q.is_address_query() {
                    // `qname` comes out of the parser lowercased, without a
                    // port or trailing dot: already in normalised form.
                    let mut allowed = self.rules.is_included_normalized(&q.qname);
                    if let Some(t) = &self.trial {
                        if host_matches(&q.qname, &t.domain) {
                            allowed = t.strategy.is_some();
                        }
                    }
                    if allowed {
                        let id = (self.next_rng() & 0xffff) as u16;
                        if let Ok(wire) = dns::build_query(&q.qname, q.qtype, id) {
                            self.stats.doh_queries += 1;
                            self.push_event(EngineEventKind::DohIntercepted, Some(q.qname.clone()), "resolving via DoH");
                            out.push(Instruction::DohQuery { wire_query: wire, original_packet: raw.to_vec() });
                            return;
                        }
                    }
                }
            }
        }
        out.push(Instruction::PassOriginal);
    }

    // -------------------------------------------------------------------
    // TCP
    // -------------------------------------------------------------------

    fn handle_tcp(&mut self, info: &PacketInfo, raw: &[u8], now_ms: u64, out: &mut Vec<Instruction>) {
        let Some(tcp) = info.tcp else {
            out.push(Instruction::PassOriginal);
            return;
        };
        let key = FlowKey::new(info, packet::IPPROTO_TCP);
        let payload = info.payload(raw);

        if tcp.flags & TCP_RST != 0 {
            self.remove_flow(&key);
            out.push(Instruction::PassOriginal);
            return;
        }

        if tcp.flags & TCP_SYN != 0 && tcp.flags & TCP_ACK == 0 {
            if !self.flows.contains_key(&key) {
                self.evict_if_needed();
                let mut f = Flow::new(now_ms);
                f.phase = Phase::SynSeen;
                f.base_seq = Some(tcp.seq.wrapping_add(1));
                self.insert_flow(key, f);
            }
            out.push(Instruction::PassOriginal);
            return;
        }

        let existing = self.flows.get(&key).map(|f| f.phase);
        if matches!(existing, Some(Phase::Decided)) {
            // The overwhelming majority of packets on a real machine take
            // this exit.
            out.push(Instruction::PassOriginal);
            return;
        }

        if payload.is_empty() {
            if tcp.flags & TCP_FIN != 0 {
                if existing == Some(Phase::Collecting) {
                    // Flush held bytes untouched before letting FIN through.
                    self.flush_flow_original(&key, out);
                    out.push(Instruction::PassOriginal);
                    return;
                }
                self.remove_flow(&key);
            }
            out.push(Instruction::PassOriginal);
            return;
        }

        if self.flows.len() >= self.max_flows && !self.flows.contains_key(&key) {
            self.evict_if_needed();
        }
        // The existing flow, or a midstream flow started from the first
        // observed data segment: one table operation instead of probe + insert.
        let flow = {
            let stats = &mut self.stats;
            let order = &mut self.order;
            match self.flows.entry(key) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let f = e.insert(Flow::midstream(now_ms));
                    stats.flows_total += 1;
                    order.push_back(key);
                    f
                }
            }
        };

        // Determine base sequence number.
        if flow.base_seq.is_none() {
            flow.base_seq = Some(tcp.seq);
        }
        let base = flow.base_seq.unwrap();
        let off_i64 = tcp.seq.wrapping_sub(base) as i32 as i64;
        if !(0..=32768).contains(&off_i64) {
            // Segment is far outside the window we buffer: flush and pass it on.
            self.flush_flow_original(&key, out);
            out.push(Instruction::PassOriginal);
            return;
        }
        let off = off_i64 as usize;
        flow.phase = Phase::Collecting;
        flow.last_ms = now_ms;

        // Duplicate / retransmission of held data: drop silently (we hold the bytes).
        if flow.held.iter().any(|s| s.off == off && s.payload_len == payload.len()) {
            out.push(Instruction::Drop);
            return;
        }
        let normalized = match normalize_packet(raw) {
            Some(n) => n,
            None => raw[..info.total_len].to_vec(),
        };
        flow.held.push(HeldSeg {
            off,
            raw: normalized,
            seq: tcp.seq,
            payload_len: payload.len(),
            flags: tcp.flags,
            ttl: info.ttl,
            packet_len: info.total_len,
        });
        if flow.held.len() > 1 {
            // Segments normally arrive in order; skip sorting in that case.
            let ordered = flow.held.windows(2).all(|w| w[0].off <= w[1].off);
            if !ordered {
                flow.held.sort_by_key(|s| s.off);
            }
        }

        let (payload, contiguous_len) = flow.contiguous();
        let held_count = flow.held.len();
        let held_total: usize = flow.held.iter().map(|s| s.payload_len).sum();
        let created = flow.created_ms;

        // Can we decide yet? The parsed protocol metadata is carried into the
        // decision so a complete ClientHello is parsed exactly once.
        let (ready, tls_info, http_info) = classify_payload(&payload);

        let force_flush = matches!(ready, Ready::Wait)
            && (held_count >= self.max_hold_segments || contiguous_len >= 16384 || now_ms.saturating_sub(created) >= self.hold_timeout_ms);

        if matches!(ready, Ready::Wait) && !force_flush {
            // Still waiting for more segments.
            out.push(Instruction::Drop);
            return;
        }

        let Some(mut flow) = self.flows.remove(&key) else {
            // Cannot happen: the flow was just inserted or found above.
            out.push(Instruction::Drop);
            return;
        };

        if force_flush {
            let held = std::mem::take(&mut flow.held);
            self.release_flow(key, flow, held, out);
            self.stats.hold_flushed += 1;
            self.push_event(EngineEventKind::HoldFlushed, None, format!("flushed {held_count} held segments after timeout/limit ({held_total} bytes)"));
            return;
        }

        self.decide_flow(key, flow, payload, contiguous_len, tls_info, http_info, now_ms, out);
    }

    /// Decide what to do with a flow whose first payload is complete. `flow`
    /// has already been taken out of the table; it is re-inserted as decided
    /// before returning.
    #[allow(clippy::too_many_arguments)]
    fn decide_flow(
        &mut self,
        key: FlowKey,
        mut flow: Flow,
        mut payload: Vec<u8>,
        contiguous_len: usize,
        tls_info: Option<ClientHelloInfo>,
        http_info: Option<HttpRequestInfo>,
        now_ms: u64,
        out: &mut Vec<Instruction>,
    ) {
        let held = std::mem::take(&mut flow.held);

        let host: Option<String> = tls_info
            .as_ref()
            .and_then(|t| t.sni.clone())
            .or_else(|| http_info.as_ref().map(|h| h.host.clone()))
            .map(|h| normalize_host(&h))
            .filter(|h| !h.is_empty());

        // The seed is drawn before `strategy` borrows `self`.
        let seed = (self.next_rng() ^ key.tag.rotate_left(24)) | 1;

        let strategy = match self.select_strategy(host.as_deref()) {
            Some(s) => s,
            None => {
                self.stats.flows_excluded += 1;
                if self.log_domains {
                    self.push_event(EngineEventKind::FlowExcluded, Self::log_domain(host.as_deref()), "domain not included or no host");
                } else {
                    self.note_excluded(now_ms);
                }
                self.release_flow(key, flow, held, out);
                return;
            }
        };
        if payload.is_empty() || held.is_empty() {
            self.release_flow(key, flow, held, out);
            return;
        }

        // Template: the first held segment (its IP/TCP headers are reused).
        let template_seg = &held[0];
        let template_info = match packet::parse_packet(&template_seg.raw) {
            Ok(i) => i,
            Err(_) => {
                self.release_flow(key, flow, held, out);
                return;
            }
        };
        // Flags from the held segment that closes the contiguous prefix.
        let last_flags = held.iter().find(|s| s.off + s.payload_len == contiguous_len).map(|s| s.flags).unwrap_or(template_seg.flags);

        let ctx = PayloadContext {
            tls: tls_info,
            http: http_info,
            host: host.clone(),
            seq: flow.base_seq.unwrap_or(template_seg.seq),
            flags: last_flags | TCP_ACK,
            ttl: template_seg.ttl,
            src_port: key.src_port(),
        };
        let (planned, payload_mutated) = strategy::plan_with_report(strategy, &mut payload, &ctx, seed, &self.decoy_host);
        let strategy_name = strategy.name.clone();

        // If the plan is a single unchanged real segment and nothing was held
        // beyond it, pass the original packets through untouched.
        let single_unchanged = !payload_mutated
            && planned.len() == 1
            && !planned[0].decoy
            && planned[0].payload.len() == payload.len()
            && planned[0].seq == ctx.seq
            && planned[0].ttl == ctx.ttl
            && !planned[0].bad_checksum
            && held.iter().all(|s| s.off + s.payload_len <= contiguous_len);

        if single_unchanged || planned.is_empty() {
            self.push_event(EngineEventKind::FlowExcluded, Self::log_domain(host.as_deref()), "strategy produced no change");
            self.release_flow(key, flow, held, out);
            return;
        }

        let mut sent_decoys = 0usize;
        let mut sent_real = 0usize;
        let mut pending: Vec<(Vec<u8>, bool)> = Vec::with_capacity(planned.len());
        for seg in &planned {
            match packet::build_tcp_segment(&template_info, &template_seg.raw, &seg.payload, seg.seq, seg.flags, seg.ttl, seg.bad_checksum) {
                Some(bytes) => {
                    if seg.decoy {
                        sent_decoys += 1;
                    } else {
                        sent_real += 1;
                    }
                    pending.push((bytes, seg.bad_checksum));
                }
                None => break,
            }
        }
        if pending.len() != planned.len() || pending.is_empty() {
            // Could not build: fall back to untouched originals.
            self.release_flow(key, flow, held, out);
            return;
        }

        out.reserve(pending.len() + held.len());
        for (bytes, bad_checksum) in pending {
            if let Ok(info) = packet::parse_packet(&bytes) {
                let fp = packet::canonical_fingerprint_with_info(&bytes, &info);
                let loc = packet::packet_location_key(&info);
                self.tracker.register(loc, fp);
            }
            out.push(Instruction::Send { bytes, bad_checksum });
        }
        self.stats.packets_modified += sent_real as u64;
        self.stats.decoys_sent += sent_decoys as u64;
        self.stats.flows_desynced += 1;
        self.push_event(
            EngineEventKind::FlowDesynced,
            Self::log_domain(host.as_deref()),
            format!("strategy '{strategy_name}' -> {sent_real} real segment(s), {sent_decoys} decoy(s)"),
        );

        // Any held bytes beyond the contiguous prefix (rare out-of-order from
        // the local stack): release them untouched after the planned packets.
        for seg in held {
            if seg.off >= contiguous_len {
                out.push(Instruction::Send { bytes: seg.raw, bad_checksum: false });
            }
        }
        self.reinsert_decided(key, flow);
    }

    /// Pass every held segment on untouched (ownership moves into the
    /// instructions; nothing is copied) and remember the flow as decided.
    fn release_flow(&mut self, key: FlowKey, mut flow: Flow, held: Vec<HeldSeg>, out: &mut Vec<Instruction>) {
        flow.held.clear();
        out.reserve(held.len());
        for seg in held {
            out.push(Instruction::Send { bytes: seg.raw, bad_checksum: false });
        }
        self.reinsert_decided(key, flow);
    }

    fn select_strategy(&self, host: Option<&str>) -> Option<&Strategy> {
        if let Some(t) = &self.trial {
            if let Some(h) = host {
                if host_matches(h, &t.domain) {
                    return t.strategy.as_ref();
                }
            }
        }
        if let Some(h) = host {
            return if self.rules.is_included_normalized(h) { Some(&self.strategy) } else { None };
        }
        // Host unknown: process only when no list restricts anything.
        if self.process_all_hosts || self.rules.allows_unknown() {
            Some(&self.strategy)
        } else {
            None
        }
    }

    fn flush_flow_original(&mut self, key: &FlowKey, out: &mut Vec<Instruction>) {
        if let Some(flow) = self.flows.get_mut(key) {
            if flow.phase == Phase::Collecting {
                let held = std::mem::take(&mut flow.held);
                out.reserve(held.len());
                for seg in held {
                    out.push(Instruction::Send { bytes: seg.raw, bad_checksum: false });
                }
                flow.phase = Phase::Decided;
                self.stats.hold_flushed += 1;
            }
        }
    }

    fn reinsert_decided(&mut self, key: FlowKey, mut flow: Flow) {
        flow.phase = Phase::Decided;
        flow.held.clear();
        self.flows.insert(key, flow);
        self.order.push_back(key);
    }

    fn insert_flow(&mut self, key: FlowKey, flow: Flow) {
        self.flows.insert(key, flow);
        self.order.push_back(key);
        self.stats.flows_total += 1;
    }

    fn remove_flow(&mut self, key: &FlowKey) {
        self.flows.remove(key);
    }

    fn evict_if_needed(&mut self) {
        let mut attempts = self.order.len().min(self.max_flows * 2 + 8);
        while self.flows.len() >= self.max_flows && attempts > 0 {
            attempts -= 1;
            let Some(k) = self.order.pop_front() else { break };
            match self.flows.get(&k) {
                Some(f) if f.phase != Phase::Decided => {
                    // Try later; collectible flows are few and get swept quickly.
                    self.order.push_back(k);
                }
                Some(_) => {
                    self.flows.remove(&k);
                    self.push_event(EngineEventKind::FlowEvicted, None, "flow table full; oldest decided flow evicted");
                }
                None => {}
            }
        }
        // If everything is collecting, drop the oldest anyway to stay bounded.
        if self.flows.len() >= self.max_flows {
            if let Some(k) = self.order.pop_front() {
                if self.flows.remove(&k).is_some() {
                    self.push_event(EngineEventKind::FlowEvicted, None, "flow table full; forced eviction");
                }
            }
        }
    }

    fn sweep(&mut self, now_ms: u64, out: &mut Vec<Instruction>) {
        if self.flows.is_empty() {
            self.stats.held_now = 0;
        } else {
            let mut timed_out: Vec<FlowKey> = Vec::new();
            let mut idle_decided: Vec<FlowKey> = Vec::new();
            let mut held_now = 0usize;
            for (k, f) in &self.flows {
                match f.phase {
                    Phase::Collecting => {
                        if now_ms.saturating_sub(f.created_ms) >= self.hold_timeout_ms {
                            timed_out.push(*k);
                        } else {
                            held_now += f.held.len();
                        }
                    }
                    Phase::Decided => {
                        if now_ms.saturating_sub(f.last_ms) >= 120_000 {
                            idle_decided.push(*k);
                        }
                    }
                    Phase::SynSeen => {}
                }
            }
            for k in timed_out {
                self.flush_flow_original(&k, out);
                self.push_event(EngineEventKind::HoldFlushed, None, "held segments flushed after timeout");
            }
            for k in idle_decided {
                self.flows.remove(&k);
            }
            self.stats.held_now = held_now;
        }
        // Drop stale entries from the order deque occasionally.
        if self.order.len() > self.flows.len().saturating_mul(4).max(4096) {
            let flows = &self.flows;
            self.order.retain(|k| flows.contains_key(k));
        }
        // Counters aggregated since the last sweep.
        self.flush_quic_events(now_ms);
        self.flush_excluded_events(now_ms);
    }
}

/// Decide whether the contiguous payload of a flow can be classified yet. On
/// `Decide`, the parsed protocol metadata (if any) is returned so the caller
/// does not have to parse the payload a second time.
fn classify_payload(payload: &[u8]) -> (Ready, Option<ClientHelloInfo>, Option<HttpRequestInfo>) {
    if payload.is_empty() {
        return (Ready::Wait, None, None);
    }
    if tls::looks_like_tls_prefix(payload) {
        return match tls::parse_client_hello(payload) {
            Ok(info) => (Ready::Decide, Some(info), None),
            Err(tls::TlsError::Incomplete) => (Ready::Wait, None, None),
            Err(_) => (Ready::Decide, None, None),
        };
    }
    if http::looks_like_http_prefix(payload) {
        return match http::parse_http_request(payload) {
            Ok(info) => (Ready::Decide, None, Some(info)),
            Err(http::HttpError::Incomplete) => (Ready::Wait, None, None),
            Err(_) => (Ready::Decide, None, None),
        };
    }
    (Ready::Decide, None, None)
}

/// True if `host` equals `domain` or is a subdomain of it.
pub fn host_matches(host: &str, domain: &str) -> bool {
    let h = normalize_host(host);
    let d = normalize_host(domain);
    if d.is_empty() || h.is_empty() {
        return false;
    }
    h == d || (h.len() > d.len() && h.ends_with(&d) && h.as_bytes()[h.len() - d.len() - 1] == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_matching() {
        assert!(host_matches("www.youtube.com", "youtube.com"));
        assert!(host_matches("youtube.com", "youtube.com"));
        assert!(!host_matches("notyoutube.com", "youtube.com"));
        assert!(host_matches("X.COM.", "x.com"));
    }

    #[test]
    fn tracker_is_bounded() {
        let mut t = InjectionTracker::new(16);
        for i in 0..100u128 {
            t.register(i as u64, i);
        }
        assert!(t.len() <= 16);
        assert!(t.may_contain_location(99));
        assert!(!t.may_contain_location(5), "evicted location must be gone");
        assert!(t.consume(99, 99));
        assert!(!t.consume(99, 99));
        assert!(!t.may_contain_location(99));
    }

    #[test]
    fn flow_key_distinguishes_every_field() {
        use std::net::Ipv6Addr;

        use crate::packet::TcpInfo;
        fn info(src: IpAddr, dst: IpAddr, sp: u16, dp: u16) -> PacketInfo {
            PacketInfo {
                version: match src {
                    IpAddr::V4(_) => 4,
                    IpAddr::V6(_) => 6,
                },
                src,
                dst,
                protocol: packet::IPPROTO_TCP,
                ttl: 64,
                l4_offset: 40,
                payload_offset: 60,
                total_len: 60,
                src_port: sp,
                dst_port: dp,
                tcp: Some(TcpInfo { seq: 1, ack: 1, flags: 0, header_len: 20 }),
                udp: None,
                fragmented: false,
            }
        }
        let v4 = info("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap(), 1000, 443);
        let base = FlowKey::new(&v4, packet::IPPROTO_TCP);
        assert_eq!(base.src_port(), 1000);
        let other = |s: &str, d: &str, sp: u16| FlowKey::new(&info(s.parse().unwrap(), d.parse().unwrap(), sp, 443), packet::IPPROTO_TCP);
        assert_ne!(base, other("10.0.0.1", "10.0.0.2", 1001), "source port");
        assert_ne!(base, other("10.0.0.1", "10.0.0.3", 1000), "destination address");
        assert_ne!(base, other("10.0.0.9", "10.0.0.2", 1000), "source address");
        // The IPv4-mapped form of the same address must not collide with IPv4.
        let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001);
        let v6_info = PacketInfo { ..info(mapped.into(), "2001:db8::1".parse().unwrap(), 1000, 443) };
        assert_ne!(base, FlowKey::new(&v6_info, packet::IPPROTO_TCP));
        // The protocol is part of the key.
        assert_ne!(base, FlowKey::new(&v4, packet::IPPROTO_UDP));
    }

    #[test]
    fn word_hasher_is_seeded_and_consistent() {
        let a = WordBuild { seed: 0x1234_5678 };
        let b = WordBuild { seed: 0x8765_4321 };
        assert_eq!(a.hash_one(42u64), a.hash_one(42u64), "same seed and key must be stable");
        assert_ne!(a.hash_one(42u64), b.hash_one(42u64), "different seeds must differ");
        // Different keys must not collide for a small sample.
        let mut set = std::collections::HashSet::new();
        for i in 0..10_000u64 {
            assert!(set.insert(a.hash_one(i)), "collision at {i}");
        }
    }
}
