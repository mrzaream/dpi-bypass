//! Deterministic malformed-input tests: every parser must return an error or
//! a consistent value for arbitrary bytes, never panic, never read out of
//! bounds. Complements the libFuzzer targets in `fuzz/`.

use dpi_core::packet::{self, ParseError};
use dpi_core::{dns, engine::Engine, http, tls, Config};

/// Small deterministic PRNG (xorshift64*).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545f4914f6cdd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() >> 24) as u8).collect()
    }
}

fn exercise_all(data: &[u8]) {
    let _ = packet::parse_packet(data);
    let _ = packet::canonical_fingerprint(data);
    let _ = packet::normalize_packet(data);
    if let Ok(info) = packet::parse_packet(data) {
        let _ = info.payload(data);
        let _ = info.l4(data);
        // A parsed packet must allow building segments from it without panicking.
        let _ = packet::build_tcp_segment(&info, data, b"abc", 1, packet::TCP_ACK, 64, false);
    }
    if let Ok(info) = tls::parse_client_hello(data) {
        if let Some(r) = info.sni_range {
            assert!(r.end <= data.len());
            assert!(std::str::from_utf8(&data[r]).is_ok());
        }
    }
    let _ = tls::looks_like_tls_prefix(data);
    let _ = http::looks_like_http_prefix(data);
    if let Ok(info) = http::parse_http_request(data) {
        assert!(info.host_name_range.end <= data.len());
        assert!(info.host_value_range.end <= data.len());
        assert!(info.header_end <= data.len());
        let mut copy = data.to_vec();
        let _ = http::apply_host_case_variation(&mut copy, &info, 7);
    }
    if let Ok(q) = dns::parse_query(data) {
        assert!(q.question_end <= data.len());
        // Only well-formed single-question queries can reach here.
        let wire = dns::build_query(&q.qname, q.qtype, q.id);
        assert!(wire.is_ok() || q.qname.len() > 253);
    }
    let _ = dns::parse_response(data);
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng::new(0x9e3779b97f4a7c15);
    for _ in 0..3000 {
        let len = rng.below(600);
        let data = rng.bytes(len);
        exercise_all(&data);
    }
}

#[test]
fn structured_random_headers_never_panic() {
    let mut rng = Rng::new(0xdeadbeef);
    for _ in 0..3000 {
        let mut data = Vec::new();
        // Make the first bytes plausibly form headers so parsers go deeper.
        match rng.below(4) {
            0 => {
                let n = rng.below(19);
                data.push(0x45);
                data.extend(rng.bytes(n));
            }
            1 => {
                let n = rng.below(39);
                data.push(0x60);
                data.extend(rng.bytes(n));
            }
            2 => {
                let n = rng.below(200);
                data.extend_from_slice(&[0x16, 0x03, 0x01]);
                data.extend(rng.bytes(n));
            }
            _ => {
                let n = rng.below(60);
                data.extend_from_slice(b"GET / HTTP/1.1\r\nHost: ");
                data.extend(rng.bytes(n));
            }
        }
        // Append random tail bytes.
        let tail = rng.below(80);
        data.extend(rng.bytes(tail));
        exercise_all(&data);
    }
}

fn mutate_loop(seed_bytes: &[u8], iterations: usize) {
    let mut rng = Rng::new(seed_bytes.len() as u64 ^ 0xabcdef);
    for _ in 0..iterations {
        let mut buf = seed_bytes.to_vec();
        if buf.is_empty() {
            break;
        }
        let mutations = 1 + rng.below(4);
        for _ in 0..mutations {
            match rng.below(4) {
                0 => {
                    let i = rng.below(buf.len());
                    buf[i] = rng.next() as u8;
                }
                1 => {
                    let i = rng.below(buf.len());
                    buf[i] = [0x00, 0xff, 0x7f, 0x80, 0xc0][rng.below(5)];
                }
                2 => {
                    let cut = rng.below(buf.len());
                    buf.truncate(cut);
                }
                _ => {
                    let i = rng.below(buf.len());
                    let v = rng.next() as u8;
                    buf.insert(i, v);
                }
            }
            if buf.is_empty() {
                break;
            }
        }
        exercise_all(&buf);
    }
}

#[test]
fn mutated_valid_tls_hello_never_panics() {
    let rec = tls::build_client_hello("www.youtube.com", 123);
    mutate_loop(&rec, 4000);
    let corrupt = tls::build_client_hello_corrupt("www.youtube.com", 124);
    mutate_loop(&corrupt, 2000);
}

#[test]
fn mutated_dns_messages_never_panic() {
    let q = dns::build_query("www.youtube.com", dns::TYPE_A, 1).unwrap();
    mutate_loop(&q, 3000);
    let resp = [0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 2, b'x', b'k', 0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4];
    mutate_loop(&resp, 2000);
}

#[test]
fn mutated_http_requests_never_panic() {
    let req = b"GET /watch HTTP/1.1\r\nHost: www.youtube.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n";
    mutate_loop(req, 4000);
}

#[test]
fn mutated_packets_never_panic_and_engine_is_robust() {
    let mut rng = Rng::new(77);
    let mut cfg = Config::default();
    cfg.max_flows = 64;
    cfg.hold_timeout_ms = 50;
    let mut engine = Engine::new(&cfg);
    for i in 0..3000u64 {
        let len = 40 + rng.below(180);
        let mut pkt = rng.bytes(len);
        // Force IPv4/TCP-ish framing half the time so the engine walks deeper.
        if i % 2 == 0 {
            pkt[0] = 0x45;
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
            pkt[16..20].copy_from_slice(&[142, 250, 185, 78]);
            let total = (len as u16).to_be_bytes();
            pkt[2..4].copy_from_slice(&total);
            pkt[32] = 0x50; // TCP data offset
            pkt[34] = 0x18; // PSH|ACK
        }
        let _ = engine.handle(&pkt, i * 3);
        let _ = engine.tick(i * 3 + 10);
        assert!(engine.active_flow_count() <= 65, "flow table exceeded bound at {i}");
    }
    assert!(engine.tick(1_000_000).len() <= 65);
}

#[test]
fn specific_header_malformations() {
    // IPv4: IHL smaller than 20, total_len smaller than IHL, huge total_len.
    let mut p = vec![0u8; 40];
    p[0] = 0x44;
    p[9] = 6;
    p[2..4].copy_from_slice(&40u16.to_be_bytes());
    assert!(packet::parse_packet(&p).is_err());
    p[0] = 0x46;
    p[2..4].copy_from_slice(&10u16.to_be_bytes());
    assert!(packet::parse_packet(&p).is_err());
    p[0] = 0x45;
    p[2..4].copy_from_slice(&65535u16.to_be_bytes());
    assert_eq!(packet::parse_packet(&p), Err(ParseError::Truncated));
    // TCP data offset < 5 and > available.
    let mut p = vec![0u8; 40];
    p[0] = 0x45;
    p[9] = 6;
    p[2..4].copy_from_slice(&40u16.to_be_bytes());
    p[20 + 12] = 0x40;
    assert_eq!(packet::parse_packet(&p), Err(ParseError::BadHeader));
    p[20 + 12] = 0xf0;
    assert_eq!(packet::parse_packet(&p), Err(ParseError::BadHeader));
    // Non-initial fragment is refused.
    p[20 + 12] = 0x50;
    p[6..8].copy_from_slice(&0x0010u16.to_be_bytes());
    assert_eq!(packet::parse_packet(&p), Err(ParseError::Fragment));
    // UDP length bigger than the IP payload.
    let mut u = vec![0u8; 32];
    u[0] = 0x45;
    u[9] = 17;
    u[2..4].copy_from_slice(&32u16.to_be_bytes());
    u[24..26].copy_from_slice(&100u16.to_be_bytes());
    assert_eq!(packet::parse_packet(&u), Err(ParseError::BadHeader));
}

#[test]
fn ipv6_extension_header_chain_is_bounded() {
    // 60 bytes of hop-by-hop headers chained 8 times then TCP: parser handles
    // at most 8 ext headers and must reject rather than loop.
    let mut p = vec![0u8; 40];
    p[0] = 0x60;
    p[6] = 0; // hop-by-hop
    p[7] = 64;
    let mut off = 40;
    for _ in 0..8 {
        p.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]); // next=0, len=0 (8 bytes)
        off += 8;
    }
    p.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]);
    off += 8;
    let plen = (off - 40) as u16;
    p[4..6].copy_from_slice(&plen.to_be_bytes());
    // With 8 chained hop-by-hop headers followed by TCP the walk limit may cut
    // it off; either way no panic and no infinite loop.
    let _ = packet::parse_packet(&p);
    // Fragment header with non-zero offset is refused.
    let mut f = vec![0u8; 40];
    f[0] = 0x60;
    f[6] = 44; // fragment header
    f[4..6].copy_from_slice(&16u16.to_be_bytes());
    // next=6, reserved=0, fragment offset field = 0x0010 (offset 2, M=0), id=1
    f.extend_from_slice(&[6, 0, 0x00, 0x10, 0, 0, 0, 1]);
    f.extend_from_slice(&[0u8; 8]);
    assert_eq!(packet::parse_packet(&f), Err(ParseError::Fragment));
}

#[test]
fn tls_length_edge_cases() {
    // Record length 0.
    let mut r = vec![0x16, 0x03, 0x01, 0x00, 0x00];
    r.extend_from_slice(&[0x01, 0, 0, 0]);
    assert!(tls::parse_client_hello(&r).is_err());
    // Handshake length larger than the record.
    let mut r = vec![0x16, 0x03, 0x01, 0x00, 0x08];
    r.extend_from_slice(&[0x01, 0x7f, 0xff, 0xff]);
    r.extend_from_slice(&[0u8; 4]);
    assert_eq!(tls::parse_client_hello(&r), Err(tls::TlsError::Invalid));
    // Session id length overflowing the record.
    let mut rec = tls::build_client_hello("x.com", 3);
    // Locate session id length: 5 (record) + 4 (hs) + 2 (version) + 32 (random)
    rec[5 + 4 + 2 + 32] = 0xff;
    assert_eq!(tls::parse_client_hello(&rec), Err(tls::TlsError::Invalid));
    // Huge SNI list length.
    let mut rec = tls::build_client_hello("x.com", 3);
    let name_pos = rec.windows(5).position(|w| w == b"x.com").expect("sni in hello");
    // 9 bytes before the name: ext type(2) ext len(2) list len(2) type(1) name len(2)
    let list_len_pos = name_pos - 5;
    rec[list_len_pos] = 0xff;
    rec[list_len_pos + 1] = 0xff;
    assert_eq!(tls::parse_client_hello(&rec), Err(tls::TlsError::Invalid));
}

#[test]
fn dns_pointer_and_label_attacks() {
    // Forward compression pointer.
    let mut m = vec![0u8; 12];
    m[5] = 1;
    m.extend_from_slice(&[0xc0, 0x20, 0, 1, 0, 1]);
    assert!(dns::parse_query(&m).is_err());
    // Self-referential pointer loop.
    let mut m = vec![0u8; 12];
    m[5] = 1;
    m.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
    assert!(dns::parse_query(&m).is_err());
    // Two-pointer loop: 12 -> 14 -> 12.
    let mut m = vec![0u8; 12];
    m[5] = 1;
    m.extend_from_slice(&[0xc0, 0x0e, 0xc0, 0x0c, 0, 1, 0, 1]);
    assert!(dns::parse_query(&m).is_err());
    // Label length 64 (invalid) and label running past the message.
    let mut m = vec![0u8; 12];
    m[5] = 1;
    m.extend_from_slice(&[64, b'a', 0, 0, 1, 0, 1]);
    assert!(dns::parse_query(&m).is_err());
    let mut m = vec![0u8; 12];
    m[5] = 1;
    m.extend_from_slice(&[63]);
    assert!(dns::parse_query(&m).is_err());
    // Overlong name (127 labels) must be rejected, not accepted.
    let mut m = vec![0u8; 12];
    m[5] = 1;
    for _ in 0..128 {
        m.push(1);
        m.push(b'a');
    }
    m.push(0);
    assert!(dns::parse_query(&m).is_err());
    // Huge ANCOUNT in a response must be bounded, not allocate wildly.
    let mut resp = vec![0u8; 12];
    resp[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    resp[6..8].copy_from_slice(&0xffffu16.to_be_bytes());
    // No answers actually present: parser must stop on truncation.
    assert!(dns::parse_response(&resp).is_err());
}
