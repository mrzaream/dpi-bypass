//! Stateful flow engine: decides which connections to touch, buffers until a
//! ClientHello / HTTP header block is complete (even across TCP segments),
//! applies the configured strategy to the first payload only, and keeps track
//! of packets it injected to avoid ever processing them twice.
//!
//! The engine is platform independent and deterministic: it takes raw packet
//! bytes plus a millisecond timestamp and returns instructions the Windows
//! service executes with WinDivert.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use crate::config::Config;
use crate::dns;
use crate::http::{self, HttpRequestInfo};
use crate::packet::{self, normalize_packet, PacketInfo, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN};
use crate::rules::{normalize_host, DomainRules};
use crate::strategy::{self, PayloadContext, PlannedSegment, Strategy};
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
    locs: HashMap<u64, u32>,
    set: HashSet<u128>,
    cap: usize,
}

impl InjectionTracker {
    pub fn new(cap: usize) -> Self {
        Self {
            order: VecDeque::with_capacity(cap.min(1024)),
            locs: HashMap::new(),
            set: HashSet::new(),
            cap: cap.max(16),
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
    /// Reassemble the contiguous prefix of the held segments.
    fn contiguous(&self) -> (Vec<u8>, usize) {
        let mut out = Vec::new();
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
    fn held_bytes(&self) -> usize {
        self.held.iter().map(|s| s.payload_len).sum()
    }
}

#[derive(Debug, Clone)]
pub struct TrialOverride {
    pub domain: String,
    /// Some(strategy): force this strategy for the domain. None: pass through
    /// the domain untouched (used for direct diagnostic probes).
    pub strategy: Option<Strategy>,
}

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
    flows: HashMap<(IpAddr, u16, IpAddr, u16, u8), Flow>,
    order: VecDeque<(IpAddr, u16, IpAddr, u16, u8)>,
    tracker: InjectionTracker,
    trial: Option<TrialOverride>,
    suspended: bool,
    stats: EngineStats,
    events: Vec<EngineEvent>,
    next_sweep_ms: u64,
    rng: u64,
    /// Optional hard override of include/exclude handling for tests.
    pub process_all_hosts: bool,
}

type FlowKey = (IpAddr, u16, IpAddr, u16, u8);

impl Engine {
    pub fn new(config: &Config) -> Self {
        let cfg = config.clone().sanitized();
        let e = Self {
            rules: DomainRules::new(&cfg.include_domains, &cfg.exclude_domains),
            strategy: cfg.strategy.clone(),
            quic_block: cfg.quic_block,
            doh_enabled: cfg.doh.enabled,
            decoy_host: cfg.decoy_host.clone(),
            log_domains: cfg.log_domains,
            max_flows: cfg.max_flows,
            hold_timeout_ms: cfg.hold_timeout_ms,
            max_hold_segments: cfg.max_hold_segments,
            flows: HashMap::new(),
            order: VecDeque::new(),
            tracker: InjectionTracker::new(4096),
            trial: None,
            suspended: false,
            stats: EngineStats::default(),
            events: Vec::new(),
            next_sweep_ms: 0,
            rng: 0x243f6a8885a308d3,
            process_all_hosts: false,
        };
        e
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
            packet::IPPROTO_UDP => self.handle_udp(&info, raw, out),
            packet::IPPROTO_TCP => self.handle_tcp(&info, raw, now_ms, out),
            _ => out.push(Instruction::PassOriginal),
        }
    }

    // -------------------------------------------------------------------
    // UDP / DNS / QUIC
    // -------------------------------------------------------------------

    fn handle_udp(&mut self, info: &PacketInfo, raw: &[u8], out: &mut Vec<Instruction>) {
        if info.fragmented {
            out.push(Instruction::PassOriginal);
            return;
        }
        if info.dst_port == 443 && self.quic_block {
            self.stats.quic_dropped += 1;
            self.push_event(EngineEventKind::QuicDropped, None, format!("dropped UDP/443 to {}", info.dst));
            out.push(Instruction::Drop);
            return;
        }
        if info.dst_port == 53 && self.doh_enabled {
            let payload = info.payload(raw);
            if let Ok(q) = dns::parse_query(payload) {
                if q.is_address_query() {
                    let mut allowed = self.rules.is_included(&q.qname);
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
        let key: FlowKey = (info.src, info.src_port, info.dst, info.dst_port, packet::IPPROTO_TCP);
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
        match existing {
            Some(Phase::Decided) => {
                out.push(Instruction::PassOriginal);
                return;
            }
            Some(Phase::SynSeen) | Some(Phase::Collecting) | None => {}
        }

        if payload.is_empty() {
            if tcp.flags & TCP_FIN != 0 {
                if existing == Some(Phase::Collecting) {
                    let key_copy = key;
                    // Flush held bytes untouched before letting FIN through.
                    self.flush_flow_original(&key_copy, out);
                    out.push(Instruction::PassOriginal);
                    return;
                }
                self.remove_flow(&key);
            }
            out.push(Instruction::PassOriginal);
            return;
        }

        if !self.flows.contains_key(&key) {
            // Midstream flow: start a flow from the first observed data segment.
            self.evict_if_needed();
            let mut f = Flow::new(now_ms);
            f.phase = Phase::Collecting;
            f.base_seq = None;
            self.insert_flow(key, f);
        }
        let flow = self.flows.get_mut(&key).expect("flow inserted");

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
        let seg = HeldSeg {
            off,
            raw: normalized,
            seq: tcp.seq,
            payload_len: payload.len(),
            flags: tcp.flags,
            ttl: info.ttl,
            packet_len: info.total_len,
        };
        flow.held.push(seg);
        if flow.held.len() > 1 {
            // Segments normally arrive in order; skip sorting in that case.
            let ordered = flow.held.windows(2).all(|w| w[0].off <= w[1].off);
            if !ordered {
                flow.held.sort_by_key(|s| s.off);
            }
        }

        let (contiguous_payload, contiguous_len) = flow.contiguous();
        let held_count = flow.held.len();
        let held_total = flow.held_bytes();
        let created = flow.created_ms;

        // Can we decide yet?
        let ready = if contiguous_payload.is_empty() {
            Ready::Wait
        } else if tls::looks_like_tls_prefix(&contiguous_payload) {
            match tls::parse_client_hello(&contiguous_payload) {
                Ok(_) => Ready::Decide,
                Err(tls::TlsError::Incomplete) => Ready::Wait,
                Err(_) => Ready::Decide,
            }
        } else if http::looks_like_http_prefix(&contiguous_payload) {
            match http::parse_http_request(&contiguous_payload) {
                Ok(_) => Ready::Decide,
                Err(http::HttpError::Incomplete) => Ready::Wait,
                Err(_) => Ready::Decide,
            }
        } else {
            Ready::Decide
        };

        let force_flush = matches!(ready, Ready::Wait)
            && (held_count >= self.max_hold_segments
                || contiguous_len >= 16384
                || now_ms.saturating_sub(created) >= self.hold_timeout_ms);

        if matches!(ready, Ready::Wait) && !force_flush {
            // Still waiting for more segments.
            out.push(Instruction::Drop);
            return;
        }

        if force_flush {
            self.flush_flow_original(&key, out);
            self.push_event(EngineEventKind::HoldFlushed, None, format!("flushed {held_count} held segments after timeout/limit ({held_total} bytes)"));
            return;
        }

        // Decide now.
        let decision_instructions = self.decide_flow(&key, now_ms);
        out.extend(decision_instructions);
    }

    fn decide_flow(&mut self, key: &FlowKey, now_ms: u64) -> Vec<Instruction> {
        let _ = now_ms;
        // Take the flow's held segments out so we can mutate self freely.
        let Some(mut flow) = self.flows.remove(key) else {
            return vec![Instruction::PassOriginal];
        };
        let (payload, contiguous_len) = flow.contiguous();
        let held = std::mem::take(&mut flow.held);

        // Parse application metadata from the contiguous prefix.
        let tls_info: Option<ClientHelloInfo> = match tls::parse_client_hello(&payload) {
            Ok(i) => Some(i),
            Err(_) => None,
        };
        let http_info: Option<HttpRequestInfo> = if tls_info.is_none() {
            http::parse_http_request(&payload).ok()
        } else {
            None
        };
        let host: Option<String> = tls_info
            .as_ref()
            .and_then(|t| t.sni.clone())
            .or_else(|| http_info.as_ref().map(|h| h.host.clone()))
            .map(|h| normalize_host(&h));
        let host = host.filter(|h| !h.is_empty());

        let strategy_choice: Option<Strategy> = self.select_strategy(host.as_deref());

        let mut out: Vec<Instruction> = Vec::new();
        let Some(strategy) = strategy_choice else {
            // Not eligible: release held originals untouched.
            for seg in &held {
                out.push(Instruction::Send { bytes: seg.raw.clone(), bad_checksum: false });
            }
            self.stats.flows_excluded += 1;
            self.push_event(EngineEventKind::FlowExcluded, Self::log_domain(host.as_deref()), "domain not included or no host");
            flow.phase = Phase::Decided;
            flow.held.clear();
            self.reinsert_decided(*key, flow);
            return out;
        };

        if payload.is_empty() || held.is_empty() {
            for seg in &held {
                out.push(Instruction::Send { bytes: seg.raw.clone(), bad_checksum: false });
            }
            flow.phase = Phase::Decided;
            self.reinsert_decided(*key, flow);
            return out;
        }

        // Template: the first held segment (its IP/TCP headers are reused).
        let template_seg = &held[0];
        let template_raw = template_seg.raw.clone();
        let template_info = match packet::parse_packet(&template_raw) {
            Ok(i) => i,
            Err(_) => {
                for seg in &held {
                    out.push(Instruction::Send { bytes: seg.raw.clone(), bad_checksum: false });
                }
                flow.phase = Phase::Decided;
                self.reinsert_decided(*key, flow);
                return out;
            }
        };
        // Flags from the held segment that closes the contiguous prefix.
        let last_flags = held
            .iter()
            .find(|s| s.off + s.payload_len == contiguous_len)
            .map(|s| s.flags)
            .unwrap_or(template_seg.flags);

        let ctx = PayloadContext {
            tls: tls_info,
            http: http_info,
            host: host.clone(),
            seq: flow.base_seq.unwrap_or(template_seg.seq),
            flags: last_flags | TCP_ACK,
            ttl: template_seg.ttl,
            src_port: key.1,
        };
        let seed = (self.next_rng() ^ (key.0.to_string().len() as u64)) | 1;
        let mut payload_mut = payload.clone();
        let planned: Vec<PlannedSegment> = strategy::plan(&strategy, &mut payload_mut, &ctx, seed, &self.decoy_host);

        // If the plan is a single unchanged real segment and nothing else was
        // held beyond it, pass the original packets through untouched.
        let single_unchanged = planned.len() == 1
            && !planned[0].decoy
            && planned[0].payload == payload
            && planned[0].seq == ctx.seq
            && planned[0].ttl == ctx.ttl
            && planned[0].bad_checksum == false
            && held.iter().all(|s| s.off + s.payload_len <= contiguous_len);

        if single_unchanged || planned.is_empty() {
            for seg in &held {
                out.push(Instruction::Send { bytes: seg.raw.clone(), bad_checksum: false });
            }
            flow.phase = Phase::Decided;
            self.push_event(EngineEventKind::FlowExcluded, Self::log_domain(host.as_deref()), "strategy produced no change");
            self.reinsert_decided(*key, flow);
            return out;
        }

        let mut sent_decoys = 0usize;
        let mut sent_real = 0usize;
        let mut ok = true;
        let mut pending: Vec<(Vec<u8>, bool)> = Vec::with_capacity(planned.len());
        for seg in &planned {
            match packet::build_tcp_segment(
                &template_info,
                &template_raw,
                &seg.payload,
                seg.seq,
                seg.flags,
                seg.ttl,
                seg.bad_checksum,
            ) {
                Some(bytes) => {
                    if seg.decoy {
                        sent_decoys += 1;
                    } else {
                        sent_real += 1;
                    }
                    pending.push((bytes, seg.bad_checksum));
                }
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok || pending.is_empty() {
            // Could not build: fall back to untouched originals.
            for seg in &held {
                out.push(Instruction::Send { bytes: seg.raw.clone(), bad_checksum: false });
            }
        } else {
            for (bytes, bad_checksum) in pending {
                if let Ok(info) = packet::parse_packet(&bytes) {
                    let fp = packet::canonical_fingerprint_with_info(&bytes, &info);
                    self.tracker.register(packet::packet_location_key(&info), fp);
                }
                out.push(Instruction::Send { bytes, bad_checksum });
            }
            self.stats.packets_modified += sent_real as u64;
            self.stats.decoys_sent += sent_decoys as u64;
            self.stats.flows_desynced += 1;
            self.push_event(
                EngineEventKind::FlowDesynced,
                Self::log_domain(host.as_deref()),
                format!("strategy '{}' -> {sent_real} real segment(s), {sent_decoys} decoy(s)", strategy.name),
            );
        }

        // Any held bytes beyond the contiguous prefix (rare out-of-order from
        // the local stack): release them untouched after the planned packets.
        for seg in held.iter().filter(|s| s.off >= contiguous_len) {
            out.push(Instruction::Send { bytes: seg.raw.clone(), bad_checksum: false });
        }

        flow.phase = Phase::Decided;
        flow.held.clear();
        self.reinsert_decided(*key, flow);
        out
    }

    fn select_strategy(&self, host: Option<&str>) -> Option<Strategy> {
        if let Some(t) = &self.trial {
            if let Some(h) = host {
                if host_matches(h, &t.domain) {
                    return t.strategy.clone();
                }
            }
        }
        if let Some(h) = host {
            if self.rules.is_included(h) {
                return Some(self.strategy.clone());
            }
            return None;
        }
        // Host unknown: process only when no list restricts anything.
        if self.process_all_hosts || self.rules.allows_unknown() {
            return Some(self.strategy.clone());
        }
        None
    }

    fn flush_flow_original(&mut self, key: &FlowKey, out: &mut Vec<Instruction>) {
        if let Some(flow) = self.flows.get_mut(key) {
            if flow.phase == Phase::Collecting {
                let held = std::mem::take(&mut flow.held);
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
        if !self.flows.contains_key(&key) {
            self.flows.insert(key, flow);
            self.order.push_back(key);
        } else {
            self.flows.insert(key, flow);
        }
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
                    // Try later; collectibles are few and get swept quickly.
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
        let mut timed_out: Vec<FlowKey> = Vec::new();
        let mut idle_decided: Vec<FlowKey> = Vec::new();
        for (k, f) in &self.flows {
            if f.phase == Phase::Collecting && now_ms.saturating_sub(f.created_ms) >= self.hold_timeout_ms {
                timed_out.push(*k);
            } else if f.phase == Phase::Decided && now_ms.saturating_sub(f.last_ms) >= 120_000 {
                idle_decided.push(*k);
            }
        }
        for k in timed_out {
            self.flush_flow_original(&k, out);
            self.push_event(EngineEventKind::HoldFlushed, None, "held segments flushed after timeout");
        }
        for k in idle_decided {
            self.flows.remove(&k);
        }
        self.stats.held_now = self.flows.values().filter(|f| f.phase == Phase::Collecting).map(|f| f.held.len()).sum();
        // Drop stale entries from the order deque occasionally.
        if self.order.len() > self.flows.len().saturating_mul(4).max(4096) {
            let flows = &self.flows;
            self.order.retain(|k| flows.contains_key(k));
        }
    }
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
}
