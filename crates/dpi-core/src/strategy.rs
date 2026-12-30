//! Composable desync strategies.
//!
//! A strategy is an ordered list of independent steps. Steps that produce
//! TCP cuts (segmentation / TLS record fragmentation) define how the first
//! payload of a connection is split into segments; decoy steps emit fake
//! packets before (or after) the real segments; host-variation steps rewrite
//! the HTTP Host header in place without changing the payload length.
//!
//! All strategies are purely functional: given the first payload of a flow
//! and its context, `plan` returns the list of packets to send. TCP sequence
//! numbers always describe the original byte stream, so the remote server
//! reassembles exactly the bytes the client sent; nothing here changes stream
//! length (which is why TLS record fragmentation is implemented as splitting
//! records across TCP segments, not as rewriting records in-stream).

use serde::{Deserialize, Serialize};

use crate::http::HttpRequestInfo;
use crate::tls::{self, ClientHelloInfo};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Step {
    Decoy(DecoySpec),
    Segment(SegmentSpec),
    Reorder(ReorderSpec),
    TlsRecordFragment(TlsRecordFragmentSpec),
    HttpHostVariation(HttpHostSpec),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct SegmentSpec {
    /// Where to cut the first payload. Unresolved cuts are skipped.
    #[serde(default)]
    pub cuts: Vec<CutSpec>,
    /// Absolute offsets used if none of `cuts` resolves (e.g. HTTP when
    /// cuts are SNI-relative). Empty means "no split".
    #[serde(default)]
    pub fallback: Vec<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum CutSpec {
    /// Absolute byte offset from the start of the payload.
    Fixed(usize),
    /// Offset relative to the first byte of the SNI host name (may be negative).
    SniOffset(i32),
    /// Middle of the SNI host name.
    SniMid,
    /// Just after the SNI host name.
    SniEnd,
    /// Just before the SNI host name.
    SniStart,
    /// Middle of the HTTP Host value's host name (without :port).
    HostMid,
    /// First byte of the HTTP Host header value.
    HostStart,
    /// Start of the k-th top-level TLS record (0 = start of payload).
    RecordStart(usize),
    /// First byte after the first TLS record's 5-byte header.
    RecordHeaderEnd,
    /// Middle of the first TLS record's payload.
    RecordMid,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ReorderSpec {
    /// Reverse segment order (out-of-order delivery).
    #[serde(default)]
    pub reverse: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct TlsRecordFragmentSpec {
    #[serde(default = "default_true")]
    pub cut_at_header_end: bool,
    #[serde(default = "default_true")]
    pub cut_at_record_mid: bool,
    #[serde(default)]
    pub cut_at_record_boundaries: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct HttpHostSpec {
    /// Randomise ASCII case of "Host" and the host name (length preserving).
    #[serde(default = "default_true")]
    pub case_variation: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum DecoyPayload {
    /// Fake packet matching the protocol of the real payload.
    Auto,
    FakeTls,
    /// Fake ClientHello with trailing junk inside the record.
    FakeTlsCorrupt,
    FakeHttp,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum DecoyVariant {
    /// Ordinary TTL, valid checksum, same sequence number (sent before the real segment).
    Plain,
    /// Low TTL so the packet never reaches the server but is seen by on-path DPI.
    LowTtl(u8),
    /// Deliberately invalid TCP checksum.
    BadChecksum,
    /// Sequence number far ahead of the receive window (server drops it, DPI may parse it).
    OutOfWindow { delta: u32 },
    /// Low TTL and invalid checksum combined.
    LowTtlBadChecksum(u8),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecoySpec {
    pub payload: DecoyPayload,
    pub variant: DecoyVariant,
    /// Host name used in the fake ClientHello / Host header. None = config default.
    #[serde(default)]
    pub host: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Strategy {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub steps: Vec<Step>,
}

impl Strategy {
    pub fn passthrough(name: &str) -> Self {
        Self { name: name.to_string(), steps: Vec::new() }
    }
}

/// Everything known about the first payload of a flow when planning.
#[derive(Debug, Clone)]
pub struct PayloadContext {
    pub tls: Option<ClientHelloInfo>,
    pub http: Option<HttpRequestInfo>,
    pub host: Option<String>,
    pub seq: u32,
    /// TCP flags of the original segment carrying the payload.
    pub flags: u8,
    pub ttl: u8,
    /// Local port of the connection (used only to derive decoy randomness).
    pub src_port: u16,
}

impl PayloadContext {
    pub fn is_tls(&self) -> bool {
        self.tls.is_some()
    }
    pub fn is_http(&self) -> bool {
        self.http.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedSegment {
    pub payload: Vec<u8>,
    pub seq: u32,
    pub ttl: u8,
    pub flags: u8,
    /// True if the TCP checksum must be sent invalid (WinDivert address
    /// gets its TCPChecksum bit cleared).
    pub bad_checksum: bool,
    /// True for decoy packets (never carries real application data).
    pub decoy: bool,
}

fn resolve_cut(cut: &CutSpec, ctx: &PayloadContext, payload_len: usize) -> Option<usize> {
    let v: i64 = match cut {
        CutSpec::Fixed(n) => *n as i64,
        CutSpec::SniOffset(rel) => {
            let r = ctx.tls.as_ref()?.sni_range.as_ref()?;
            r.start as i64 + *rel as i64
        }
        CutSpec::SniMid => {
            let r = ctx.tls.as_ref()?.sni_range.as_ref()?;
            (r.start + r.len() / 2) as i64
        }
        CutSpec::SniEnd => {
            let r = ctx.tls.as_ref()?.sni_range.as_ref()?;
            r.end as i64
        }
        CutSpec::SniStart => {
            let r = ctx.tls.as_ref()?.sni_range.as_ref()?;
            r.start as i64
        }
        CutSpec::HostMid => {
            let h = ctx.http.as_ref()?;
            let value = &h.host_value_range;
            // Hostname length without :port approximated from lowercase host.
            let host_chars = h.host.len();
            (value.start + host_chars / 2) as i64
        }
        CutSpec::HostStart => ctx.http.as_ref()?.host_value_range.start as i64,
        CutSpec::RecordStart(k) => {
            let t = ctx.tls.as_ref()?;
            *t.record_starts.get(*k)? as i64
        }
        CutSpec::RecordHeaderEnd => {
            let t = ctx.tls.as_ref()?;
            if t.first_record_len >= 5 {
                5
            } else {
                return None;
            }
        }
        CutSpec::RecordMid => {
            let t = ctx.tls.as_ref()?;
            let body = t.first_record_len.checked_sub(5)?;
            (5 + body / 2) as i64
        }
    };
    if v <= 0 || v as usize >= payload_len {
        return None;
    }
    Some(v as usize)
}

/// Build a decoy payload for the protocol in use. Returns None when the
/// requested decoy payload does not apply to this protocol.
fn decoy_payload_bytes(kind: &DecoyPayload, ctx: &PayloadContext, host: &str, seed: u64) -> Option<Vec<u8>> {
    let tls_ok = ctx.is_tls();
    let http_ok = ctx.is_http();
    match kind {
        DecoyPayload::Auto => {
            if tls_ok {
                Some(tls::build_client_hello(host, seed))
            } else if http_ok {
                Some(build_fake_http(host))
            } else {
                None
            }
        }
        DecoyPayload::FakeTls => tls_ok.then(|| tls::build_client_hello(host, seed)),
        DecoyPayload::FakeTlsCorrupt => tls_ok.then(|| tls::build_client_hello_corrupt(host, seed)),
        DecoyPayload::FakeHttp => http_ok.then(|| build_fake_http(host)),
    }
}

/// A minimal but well-formed HTTP request used for decoys.
pub fn build_fake_http(host: &str) -> Vec<u8> {
    format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.5\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

/// Produce the packet plan for the first payload of a flow.
///
/// `payload` is modified in place by host-variation steps (length preserving).
/// `decoy_host` is the configured default decoy host name.
pub fn plan(
    strategy: &Strategy,
    payload: &mut [u8],
    ctx: &PayloadContext,
    seed: u64,
    decoy_host: &str,
) -> Vec<PlannedSegment> {
    plan_with_report(strategy, payload, ctx, seed, decoy_host).0
}

/// Same as [`plan`], additionally reporting whether any step rewrote
/// `payload` in place. The engine uses that to tell a genuinely unchanged
/// flow from one whose bytes were rewritten to the same length.
pub fn plan_with_report(
    strategy: &Strategy,
    payload: &mut [u8],
    ctx: &PayloadContext,
    seed: u64,
    decoy_host: &str,
) -> (Vec<PlannedSegment>, bool) {
    let len = payload.len();
    if len == 0 {
        return (Vec::new(), false);
    }
    let mut payload_mutated = false;

    // 1. In-place transformations (before cuts are resolved; ranges unchanged).
    for step in &strategy.steps {
        if let Step::HttpHostVariation(spec) = step {
            if spec.case_variation {
                if let Some(http) = &ctx.http {
                    payload_mutated |= crate::http::apply_host_case_variation(payload, http, seed ^ 0x55aa_55aa);
                }
            }
        }
    }

    // 2. Collect cuts from all segmentation steps. Cut offsets are few; one
    // heap buffer holds them, sorted and deduplicated once at the end.
    let mut cuts: Vec<usize> = Vec::new();
    let mut saw_cut_step = false;
    let mut reorder_reverse = false;
    let mut decoys_before: Vec<PlannedSegment> = Vec::new();
    let mut decoys_after: Vec<PlannedSegment> = Vec::new();
    let mut decoy_idx = 0u64;

    for step in &strategy.steps {
        match step {
            Step::HttpHostVariation(_) => {}
            Step::Segment(spec) => {
                saw_cut_step = true;
                let before = cuts.len();
                for c in &spec.cuts {
                    if let Some(off) = resolve_cut(c, ctx, len) {
                        cuts.push(off);
                    }
                }
                if cuts.len() == before {
                    // No symbolic cut resolved (e.g. an SNI-relative cut on an
                    // HTTP request): use the absolute fallback offsets.
                    for &off in &spec.fallback {
                        if off > 0 && off < len {
                            cuts.push(off);
                        }
                    }
                }
            }
            Step::TlsRecordFragment(spec) => {
                saw_cut_step = true;
                if ctx.is_tls() {
                    if spec.cut_at_header_end && len > 5 {
                        cuts.push(5);
                    }
                    if let Some(t) = &ctx.tls {
                        if spec.cut_at_record_boundaries {
                            cuts.extend(t.record_starts.iter().skip(1).copied().filter(|&st| st > 0 && st < len));
                        }
                        if spec.cut_at_record_mid && t.first_record_len > 5 {
                            let mid = 5 + (t.first_record_len - 5) / 2;
                            if mid > 0 && mid < len {
                                cuts.push(mid);
                            }
                        }
                    }
                }
            }
            Step::Reorder(spec) => {
                if spec.reverse {
                    reorder_reverse = true;
                }
            }
            Step::Decoy(spec) => {
                let host = spec.host.as_deref().unwrap_or(decoy_host);
                let fake_payload = match decoy_payload_bytes(&spec.payload, ctx, host, seed ^ (decoy_idx * 0x9e37)) {
                    Some(p) => p,
                    None => {
                        decoy_idx += 1;
                        continue;
                    }
                };
                let (ttl, bad_checksum, seq) = match &spec.variant {
                    DecoyVariant::Plain => (ctx.ttl, false, ctx.seq),
                    DecoyVariant::LowTtl(t) => (*t, false, ctx.seq),
                    DecoyVariant::BadChecksum => (ctx.ttl, true, ctx.seq),
                    DecoyVariant::OutOfWindow { delta } => {
                        (ctx.ttl, false, ctx.seq.wrapping_add(len as u32).wrapping_add(*delta))
                    }
                    DecoyVariant::LowTtlBadChecksum(t) => (*t, true, ctx.seq),
                };
                let pkt = PlannedSegment {
                    payload: fake_payload,
                    seq,
                    ttl,
                    flags: crate::packet::TCP_ACK | crate::packet::TCP_PSH,
                    bad_checksum,
                    decoy: true,
                };
                if saw_cut_step {
                    decoys_after.push(pkt);
                } else {
                    decoys_before.push(pkt);
                }
                decoy_idx += 1;
            }
        }
    }

    // 3. Build real segments: the payload between consecutive boundaries
    //    `[0, cut..., len]`.
    cuts.sort_unstable();
    cuts.dedup();
    cuts.retain(|&c| c > 0 && c < len);

    let total = cuts.len() + 1;
    let mut segments: Vec<PlannedSegment> = Vec::with_capacity(total);
    let base_flags = ctx.flags & !(crate::packet::TCP_PSH | crate::packet::TCP_SYN | crate::packet::TCP_RST | crate::packet::TCP_FIN);
    let mut start = 0usize;
    for (i, end) in cuts.iter().copied().chain(std::iter::once(len)).enumerate() {
        if end <= start {
            continue;
        }
        let is_last = i + 1 == total;
        let mut flags = base_flags;
        if is_last && (ctx.flags & crate::packet::TCP_PSH) != 0 {
            flags |= crate::packet::TCP_PSH;
        }
        if is_last && (ctx.flags & crate::packet::TCP_FIN) != 0 {
            flags |= crate::packet::TCP_FIN;
        }
        segments.push(PlannedSegment {
            payload: payload[start..end].to_vec(),
            seq: ctx.seq.wrapping_add(start as u32),
            ttl: ctx.ttl,
            flags,
            bad_checksum: false,
            decoy: false,
        });
        start = end;
    }
    if reorder_reverse && segments.len() > 1 {
        segments.reverse();
    }

    let mut out = Vec::with_capacity(decoys_before.len() + decoys_after.len() + segments.len());
    out.append(&mut decoys_before);
    out.append(&mut segments);
    out.append(&mut decoys_after);
    (out, payload_mutated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http;

    fn tls_ctx(rec: &[u8]) -> PayloadContext {
        let info = tls::parse_client_hello(rec).unwrap();
        PayloadContext {
            host: info.sni.clone(),
            tls: Some(info),
            http: None,
            seq: 1000,
            flags: crate::packet::TCP_ACK | crate::packet::TCP_PSH,
            ttl: 64,
            src_port: 50000,
        }
    }

    #[test]
    fn split_mid_sni_reassembles() {
        let rec = tls::build_client_hello("www.youtube.com", 3);
        let ctx = tls_ctx(&rec);
        let strat = Strategy {
            name: "t".into(),
            steps: vec![Step::Segment(SegmentSpec { cuts: vec![CutSpec::SniMid], fallback: vec![] })],
        };
        let mut payload = rec.clone();
        let plan = plan(&strat, &mut payload, &ctx, 1, "www.microsoft.com");
        assert_eq!(plan.len(), 2);
        assert!(plan.iter().all(|p| !p.decoy));
        // Reassemble in sequence order.
        let mut ordered = plan.clone();
        ordered.sort_by_key(|p| p.seq);
        let mut joined = Vec::new();
        for p in &ordered {
            assert_eq!(p.seq, 1000u32.wrapping_add(joined.len() as u32));
            joined.extend_from_slice(&p.payload);
        }
        assert_eq!(joined, rec);
        // The cut must be strictly inside the SNI.
        let sni = ctx.tls.as_ref().unwrap().sni_range.clone().unwrap();
        let first_end = plan[0].seq.wrapping_sub(1000) as usize + plan[0].payload.len();
        assert!(first_end > sni.start && first_end < sni.end);
    }

    #[test]
    fn disorder_sends_tail_first_with_correct_seq() {
        let rec = tls::build_client_hello("x.com", 5);
        let ctx = tls_ctx(&rec);
        let strat = Strategy {
            name: "d".into(),
            steps: vec![
                Step::Segment(SegmentSpec { cuts: vec![CutSpec::Fixed(10)], fallback: vec![] }),
                Step::Reorder(ReorderSpec { reverse: true }),
            ],
        };
        let mut payload = rec.clone();
        let plan = plan(&strat, &mut payload, &ctx, 1, "a.com");
        assert_eq!(plan.len(), 2);
        assert_eq!(plan[0].seq, 1010);
        assert_eq!(plan[1].seq, 1000);
        assert_eq!(plan[0].payload.len() + plan[1].payload.len(), rec.len());
    }

    #[test]
    fn decoy_low_ttl_comes_before_real_segments() {
        let rec = tls::build_client_hello("x.com", 5);
        let ctx = tls_ctx(&rec);
        let strat = Strategy {
            name: "decoy".into(),
            steps: vec![
                Step::Decoy(DecoySpec { payload: DecoyPayload::Auto, variant: DecoyVariant::LowTtl(4), host: None }),
                Step::Segment(SegmentSpec { cuts: vec![CutSpec::SniMid], fallback: vec![] }),
            ],
        };
        let mut payload = rec.clone();
        let plan = plan(&strat, &mut payload, &ctx, 9, "www.microsoft.com");
        assert_eq!(plan.len(), 3);
        assert!(plan[0].decoy);
        assert_eq!(plan[0].ttl, 4);
        // Decoy is a parseable ClientHello for the decoy host.
        let dec = tls::parse_client_hello(&plan[0].payload).unwrap();
        assert_eq!(dec.sni.as_deref(), Some("www.microsoft.com"));
        assert!(plan[1..].iter().all(|p| !p.decoy && p.ttl == 64));
    }

    #[test]
    fn out_of_window_seq_far_ahead() {
        let rec = tls::build_client_hello("x.com", 5);
        let ctx = tls_ctx(&rec);
        let strat = Strategy {
            name: "oow".into(),
            steps: vec![Step::Decoy(DecoySpec {
                payload: DecoyPayload::FakeTls,
                variant: DecoyVariant::OutOfWindow { delta: 70000 },
                host: Some("www.bing.com".into()),
            })],
        };
        let mut payload = rec.clone();
        let plan = plan(&strat, &mut payload, &ctx, 9, "www.microsoft.com");
        assert_eq!(plan.len(), 2);
        assert!(plan[0].decoy);
        assert!(plan[0].seq > 71000);
        assert!(!plan[0].bad_checksum);
        assert!(!plan[1].decoy);
        assert_eq!(plan[1].seq, 1000);
    }

    #[test]
    fn bad_checksum_decoy() {
        let rec = tls::build_client_hello("x.com", 5);
        let ctx = tls_ctx(&rec);
        let strat = Strategy {
            name: "bs".into(),
            steps: vec![Step::Decoy(DecoySpec {
                payload: DecoyPayload::Auto,
                variant: DecoyVariant::BadChecksum,
                host: None,
            })],
        };
        let mut payload = rec.clone();
        let plan = plan(&strat, &mut payload, &ctx, 9, "www.microsoft.com");
        assert_eq!(plan.len(), 2);
        assert!(plan[0].decoy);
        assert!(plan[0].bad_checksum);
        assert!(!plan[1].decoy);
    }

    #[test]
    fn http_host_variation_and_host_mid_split() {
        let req = b"GET / HTTP/1.1\r\nHost: www.youtube.com\r\nUser-Agent: t\r\n\r\n".to_vec();
        let info = http::parse_http_request(&req).unwrap();
        let ctx = PayloadContext {
            tls: None,
            http: Some(info),
            host: Some("www.youtube.com".into()),
            seq: 500,
            flags: crate::packet::TCP_ACK | crate::packet::TCP_PSH,
            ttl: 64,
            src_port: 1000,
        };
        let strat = Strategy {
            name: "http".into(),
            steps: vec![
                Step::HttpHostVariation(HttpHostSpec { case_variation: true }),
                Step::Segment(SegmentSpec { cuts: vec![CutSpec::HostMid], fallback: vec![10] }),
            ],
        };
        let mut payload = req.clone();
        let plan = plan(&strat, &mut payload, &ctx, 77, "www.microsoft.com");
        assert_eq!(plan.len(), 2);
        assert_eq!(plan[0].payload.len() + plan[1].payload.len(), req.len());
        assert_ne!(payload, req);
        let joined: Vec<u8> = plan.iter().flat_map(|p| p.payload.clone()).collect();
        assert_eq!(joined, payload);
        let reparsed = http::parse_http_request(&joined).unwrap();
        assert_eq!(reparsed.host, "www.youtube.com");
    }

    #[test]
    fn tls_record_fragment_cuts() {
        let rec = tls::build_client_hello("www.youtube.com", 11);
        let ctx = tls_ctx(&rec);
        let strat = Strategy {
            name: "rf".into(),
            steps: vec![Step::TlsRecordFragment(TlsRecordFragmentSpec {
                cut_at_header_end: true,
                cut_at_record_mid: true,
                cut_at_record_boundaries: false,
            })],
        };
        let mut payload = rec.clone();
        let plan = plan(&strat, &mut payload, &ctx, 1, "a.com");
        assert_eq!(plan.len(), 3);
        assert_eq!(plan[0].payload.len(), 5);
    }
}
