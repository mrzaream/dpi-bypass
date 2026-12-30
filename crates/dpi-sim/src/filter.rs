//! Simulated on-path DPI filter.

use std::collections::HashMap;
use std::net::IpAddr;

use dpi_core::packet::{self, IPPROTO_TCP, IPPROTO_UDP, TCP_ACK, TCP_RST, TCP_SYN};
use dpi_core::{dns, http, tls};

use crate::packet::{inject_client_reset, packet_checksums_valid};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    /// Inject an RST towards the client.
    Reset,
    /// Silently drop.
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterMode {
    /// Reassemble the first payload bytes of a TCP connection by sequence
    /// number (up to `reassembly_limit`) before pattern matching.
    Reassemble,
    /// Inspect each TCP segment independently (no reassembly across segments).
    PerSegment,
}

#[derive(Debug, Clone)]
pub struct FilterRule {
    pub blocked_keywords: Vec<String>,
    pub action: FilterAction,
    pub block_http_host: bool,
    /// Ignore packets with invalid TCP checksums (do not base a block on them).
    pub checksum_aware: bool,
    /// Block a TLS ClientHello that arrived in fewer than this many segments
    /// (0 = disabled). Models "drop any one-segment ClientHello" filters.
    pub min_client_hello_segments: usize,
    pub reassembly_limit: usize,
    pub mode: FilterMode,
}

impl Default for FilterRule {
    fn default() -> Self {
        Self {
            blocked_keywords: vec!["youtube".into(), "x.com".into(), "twitter".into()],
            action: FilterAction::Reset,
            block_http_host: true,
            checksum_aware: false,
            min_client_hello_segments: 0,
            reassembly_limit: 4096,
            mode: FilterMode::Reassemble,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct FilterStats {
    pub tcp_inspected: u64,
    pub blocked_packets: u64,
    pub blocked_connections: u64,
    pub allowed_connections: u64,
    pub udp_blocked: u64,
    pub invalid_checksum_skipped: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Pending,
    Allow,
    Block(FilterAction),
}

#[derive(Debug)]
struct Conn {
    base_seq: Option<u32>,
    chunks: Vec<(usize, Vec<u8>)>,
    /// Distinct data segment fingerprints (offset, and first 8 payload bytes
    /// hash) to count how the ClientHello was delivered.
    distinct_segments: Vec<(usize, usize)>,
    verdict: Verdict,
}

impl Conn {
    fn new() -> Self {
        Self { base_seq: None, chunks: Vec::new(), distinct_segments: Vec::new(), verdict: Verdict::Pending }
    }

    /// Reassemble the contiguous prefix of buffered payload bytes starting at
    /// offset 0. Overlapping bytes keep the first-received content.
    fn assembled(&self, limit: usize) -> Vec<u8> {
        let mut out = vec![0u8; limit];
        let mut covered = vec![false; limit];
        let mut max_end = 0usize;
        // `chunks` is kept in arrival order so first-wins semantics hold.
        for (off, data) in &self.chunks {
            for (i, b) in data.iter().enumerate() {
                let pos = off + i;
                if pos >= limit {
                    break;
                }
                if !covered[pos] {
                    covered[pos] = true;
                    out[pos] = *b;
                    max_end = max_end.max(pos + 1);
                }
            }
        }
        // Find the first gap.
        let mut end = 0usize;
        while end < limit && covered[end] {
            end += 1;
        }
        let _ = max_end;
        out.truncate(end);
        out
    }
}

#[derive(Debug)]
pub struct DpiFilter {
    pub rule: FilterRule,
    pub stats: FilterStats,
    conns: HashMap<(IpAddr, u16, IpAddr, u16), Conn>,
    /// Poisoned DNS answers handed out for blocked domains.
    pub poisoned_dns: HashMap<String, IpAddr>,
    /// Clean answers the filter would return for non-blocked domains.
    pub clean_dns: HashMap<String, IpAddr>,
    pub dns_queries_seen: Vec<String>,
    pub quic_seen: u64,
}

impl DpiFilter {
    pub fn new(rule: FilterRule) -> Self {
        Self {
            rule,
            stats: FilterStats::default(),
            conns: HashMap::new(),
            poisoned_dns: HashMap::new(),
            clean_dns: HashMap::new(),
            dns_queries_seen: Vec::new(),
            quic_seen: 0,
        }
    }

    pub fn with_poison(mut self, domain: &str, ip: &str) -> Self {
        self.poisoned_dns.insert(domain.to_ascii_lowercase(), ip.parse().expect("valid ip"));
        self
    }

    pub fn with_clean(mut self, domain: &str, ip: &str) -> Self {
        self.clean_dns.insert(domain.to_ascii_lowercase(), ip.parse().expect("valid ip"));
        self
    }

    fn keyword(&self, text: &str) -> bool {
        keyword(&self.rule, text)
    }

    pub fn reset_connections(&mut self) {
        self.conns.clear();
    }

    /// Inspect a packet travelling client -> server.
    ///
    /// Returns `(pass_to_server, optional_rst_packet_for_client)`.
    pub fn inspect(&mut self, raw: &[u8]) -> (bool, Option<Vec<u8>>) {
        let Ok(info) = packet::parse_packet(raw) else {
            return (true, None);
        };
        if info.protocol == IPPROTO_UDP {
            return self.inspect_udp(&info, raw);
        }
        if info.protocol != IPPROTO_TCP {
            return (true, None);
        }
        let Some(tcp) = info.tcp else { return (true, None) };
        if tcp.flags & TCP_RST != 0 {
            return (true, None);
        }
        if self.rule.checksum_aware && !packet_checksums_valid(raw) {
            self.stats.invalid_checksum_skipped += 1;
            // Invalid checksum: filter cannot trust it, lets it through uninspected.
            return (true, None);
        }
        if tcp.flags & TCP_SYN != 0 && tcp.flags & TCP_ACK == 0 {
            self.conns.insert((info.src, info.src_port, info.dst, info.dst_port), Conn::new());
            return (true, None);
        }
        let payload = info.payload(raw);
        let key = (info.src, info.src_port, info.dst, info.dst_port);
        let conn = self.conns.entry(key).or_insert_with(Conn::new);

        match conn.verdict {
            Verdict::Allow => {
                self.stats.tcp_inspected += 1;
                return (true, None);
            }
            Verdict::Block(FilterAction::Drop) => {
                self.stats.blocked_packets += 1;
                return (false, None);
            }
            Verdict::Block(FilterAction::Reset) => {
                self.stats.blocked_packets += 1;
                return (false, inject_client_reset(raw));
            }
            Verdict::Pending => {}
        }
        if payload.is_empty() {
            return (true, None);
        }
        self.stats.tcp_inspected += 1;

        if conn.base_seq.is_none() {
            conn.base_seq = Some(tcp.seq);
        }
        let base = conn.base_seq.unwrap();
        let off_i = tcp.seq.wrapping_sub(base) as i32;
        if !(0..=1_000_000).contains(&off_i) {
            // Far out of what the filter models (e.g. out-of-window decoys).
            return (true, None);
        }
        let off = off_i as usize;
        let dup = conn.chunks.iter().any(|(o, d)| *o == off && d.as_slice() == payload);
        if !dup {
            conn.chunks.push((off, payload.to_vec()));
            if !conn.distinct_segments.iter().any(|(o, l)| *o == off && *l == payload.len()) {
                conn.distinct_segments.push((off, payload.len()));
            }
        }

        let verdict = decide_conn(&self.rule, conn);
        conn.verdict = verdict;
        match verdict {
            Verdict::Pending | Verdict::Allow => {
                if verdict == Verdict::Allow {
                    self.stats.allowed_connections += 1;
                }
                (true, None)
            }
            Verdict::Block(action) => {
                self.stats.blocked_connections += 1;
                self.stats.blocked_packets += 1;
                match action {
                    FilterAction::Reset => (false, inject_client_reset(raw)),
                    FilterAction::Drop => (false, None),
                }
            }
        }
    }

}

fn decide_conn(rule: &FilterRule, conn: &Conn) -> Verdict {
    let limit = rule.reassembly_limit.max(64);
    match rule.mode {
            FilterMode::PerSegment => {
                // Inspect each received chunk on its own. Only segments that
                // begin with a full pattern can match.
                for (_, chunk) in &conn.chunks {
                    if let Some(v) = match_complete(rule, chunk, 1) {
                        return v;
                    }
                }
                Verdict::Pending
            }
            FilterMode::Reassemble => {
                let stream = conn.assembled(limit);
                if stream.is_empty() {
                    return Verdict::Pending;
                }
                // Not TLS and not HTTP at all: allow the connection.
                let first = stream[0];
                if first != tls::TLS_RECORD_HANDSHAKE && !http::looks_like_http_prefix(&stream) {
                    return Verdict::Allow;
                }
                // Try to match the complete pattern now.
                if let Some(v) = match_complete(rule, &stream, conn.distinct_segments.len()) {
                    return v;
                }
                // Still incomplete: give up once the buffer or segment budget is exhausted.
                let exhausted = stream.len() >= limit || conn.chunks.len() >= 32;
                if exhausted {
                    return Verdict::Allow;
                }
                Verdict::Pending
            }
    }
}

fn keyword(rule: &FilterRule, text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    rule.blocked_keywords.iter().any(|k| t.contains(k))
}

/// Try to fully match `stream`. `segment_count` is the number of distinct
/// TCP segments the bytes arrived in.
fn match_complete(rule: &FilterRule, stream: &[u8], segment_count: usize) -> Option<Verdict> {
        if stream.is_empty() {
            return None;
        }
        if stream[0] == tls::TLS_RECORD_HANDSHAKE {
            match tls::parse_client_hello(stream) {
                Ok(info) => {
                    if rule.min_client_hello_segments > 0 && segment_count < rule.min_client_hello_segments {
                        return Some(Verdict::Block(rule.action));
                    }
                    if let Some(sni) = &info.sni {
                        if keyword(rule, sni) {
                            return Some(Verdict::Block(rule.action));
                        }
                    }
                    return Some(Verdict::Allow);
                }
                Err(tls::TlsError::Incomplete) => return None,
                Err(_) => return Some(Verdict::Allow),
            }
        }
        if rule.block_http_host && http::looks_like_http_prefix(stream) {
            match http::parse_http_request(stream) {
                Ok(info) => {
                    if keyword(rule, &info.host) {
                        return Some(Verdict::Block(rule.action));
                    }
                    return Some(Verdict::Allow);
                }
                Err(http::HttpError::Incomplete) => return None,
                Err(_) => return Some(Verdict::Allow),
            }
        }
    None
}

impl DpiFilter {
    fn inspect_udp(&mut self, info: &packet::PacketInfo, raw: &[u8]) -> (bool, Option<Vec<u8>>) {
        if info.dst_port == 443 {
            self.quic_seen += 1;
            self.stats.udp_blocked += 1;
            return (false, None);
        }
        if info.dst_port == 53 {
            let payload = info.payload(raw);
            if let Ok(q) = dns::parse_query(payload) {
                self.dns_queries_seen.push(q.qname.clone());
                if self.keyword(&q.qname) {
                    self.stats.udp_blocked += 1;
                    return (false, None);
                }
                // Non-blocked: deliver through the clean answer map (if any)
                // is handled by the harness; here we just pass it.
            }
        }
        (true, None)
    }
}
