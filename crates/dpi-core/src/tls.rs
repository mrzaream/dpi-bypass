//! TLS ClientHello inspection: SNI extraction, record boundaries and
//! construction of realistic decoy ClientHellos.

use std::ops::Range;

pub const TLS_RECORD_HANDSHAKE: u8 = 0x16;
pub const TLS_RECORD_CCS: u8 = 0x14;
pub const TLS_RECORD_APPDATA: u8 = 0x17;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsError {
    /// Not a TLS handshake record (pass through, do not buffer).
    NotTls,
    /// Valid prefix so far but more bytes are needed.
    Incomplete,
    /// Structurally invalid; stop waiting for more data.
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloInfo {
    /// SNI host name, if present.
    pub sni: Option<String>,
    /// Byte range of the SNI host name inside the payload passed to the parser.
    pub sni_range: Option<Range<usize>>,
    /// Length of the first TLS record including its 5-byte header.
    pub first_record_len: usize,
    /// Offsets (inside the payload) at which top-level TLS records start.
    pub record_starts: Vec<usize>,
    /// Total bytes of the contiguous TLS records recognised in the buffer.
    pub records_total_len: usize,
}

impl ClientHelloInfo {
    pub fn sni_offset(&self) -> Option<usize> {
        self.sni_range.as_ref().map(|r| r.start)
    }
    pub fn sni_len(&self) -> usize {
        self.sni_range.as_ref().map(|r| r.len()).unwrap_or(0)
    }
}

/// Quick check used by the engine to decide whether to start buffering a
/// payload that may be a ClientHello split over several TCP segments.
pub fn looks_like_tls_prefix(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    if payload[0] != TLS_RECORD_HANDSHAKE {
        return false;
    }
    if payload.len() >= 2 && payload[1] != 0x03 {
        return false;
    }
    if payload.len() >= 6 && payload[5] != 0x01 {
        // Handshake type must be ClientHello(1) for the first record.
        return false;
    }
    true
}

fn be16(b: &[u8], off: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]) as usize)
}

fn be24(b: &[u8], off: usize) -> Option<usize> {
    Some(((*b.get(off)? as usize) << 16) | ((*b.get(off + 1)? as usize) << 8) | *b.get(off + 2)? as usize)
}

/// Collect the offsets of top-level TLS records and their total contiguous
/// length. Records are only followed while they are complete in `payload`.
fn scan_records(payload: &[u8]) -> (Vec<usize>, usize) {
    let mut starts = Vec::new();
    let mut off = 0usize;
    while off + 5 <= payload.len() {
        let content_type = payload[off];
        // Handshake and application data records only; stop at anything odd.
        if content_type != TLS_RECORD_HANDSHAKE && content_type != TLS_RECORD_APPDATA && content_type != TLS_RECORD_CCS {
            break;
        }
        if payload[off + 1] != 0x03 {
            break;
        }
        let len = match be16(payload, off + 3) {
            Some(l) => l,
            None => break,
        };
        if off + 5 + len > payload.len() {
            break;
        }
        starts.push(off);
        off += 5 + len;
    }
    (starts, off)
}

/// Parse the first TLS record of `payload` as a ClientHello.
pub fn parse_client_hello(payload: &[u8]) -> Result<ClientHelloInfo, TlsError> {
    if payload.is_empty() {
        return Err(TlsError::NotTls);
    }
    if payload[0] != TLS_RECORD_HANDSHAKE {
        return Err(TlsError::NotTls);
    }
    if payload.len() < 2 {
        return Err(TlsError::Incomplete);
    }
    if payload[1] != 0x03 {
        return Err(TlsError::NotTls);
    }
    if payload.len() < 5 {
        return Err(TlsError::Incomplete);
    }
    let rec_len = be16(payload, 3).ok_or(TlsError::Incomplete)?;
    if rec_len == 0 || rec_len > 16384 + 2048 {
        return Err(TlsError::Invalid);
    }
    if payload.len() < 5 + rec_len {
        return Err(TlsError::Incomplete);
    }
    let rec_end = 5 + rec_len;
    // Handshake header.
    if payload[5] != 0x01 {
        return Err(TlsError::NotTls);
    }
    let hs_len = be24(payload, 6).ok_or(TlsError::Incomplete)?;
    if !(38..=131072).contains(&hs_len) {
        return Err(TlsError::Invalid);
    }
    if 9 + hs_len > rec_end {
        // ClientHello split over multiple TLS records is not produced by
        // mainstream browsers; treat as unsupported rather than guessing.
        return Err(TlsError::Invalid);
    }
    let end = 9 + hs_len;

    // Legacy version (2), random (32).
    let mut p = 9 + 2 + 32;
    // Session ID.
    let sid_len = *payload.get(p).ok_or(TlsError::Invalid)? as usize;
    p += 1;
    if p + sid_len > end {
        return Err(TlsError::Invalid);
    }
    p += sid_len;
    // Cipher suites.
    let cs_len = be16(payload, p).ok_or(TlsError::Invalid)?;
    p += 2;
    if cs_len < 2 || cs_len % 2 != 0 || p + cs_len > end {
        return Err(TlsError::Invalid);
    }
    p += cs_len;
    // Compression methods.
    let comp_len = *payload.get(p).ok_or(TlsError::Invalid)? as usize;
    p += 1;
    if comp_len == 0 || p + comp_len > end {
        return Err(TlsError::Invalid);
    }
    p += comp_len;

    let mut sni: Option<String> = None;
    let mut sni_range: Option<Range<usize>> = None;
    if p < end {
        let exts_len = be16(payload, p).ok_or(TlsError::Invalid)?;
        p += 2;
        if p + exts_len > end {
            return Err(TlsError::Invalid);
        }
        let exts_end = p + exts_len;
        while p + 4 <= exts_end {
            let etype = be16(payload, p).ok_or(TlsError::Invalid)?;
            let elen = be16(payload, p + 2).ok_or(TlsError::Invalid)?;
            p += 4;
            if p + elen > exts_end {
                return Err(TlsError::Invalid);
            }
            if etype == 0x0000 {
                // server_name extension
                if elen < 2 {
                    return Err(TlsError::Invalid);
                }
                let list_len = be16(payload, p).ok_or(TlsError::Invalid)?;
                let list_end = p + 2 + list_len;
                if list_end > p + elen || list_len < 3 {
                    return Err(TlsError::Invalid);
                }
                let mut q = p + 2;
                while q + 3 <= list_end {
                    let name_type = payload[q];
                    let name_len = be16(payload, q + 1).ok_or(TlsError::Invalid)?;
                    q += 3;
                    if q + name_len > list_end {
                        return Err(TlsError::Invalid);
                    }
                    if name_type == 0 {
                        let bytes = &payload[q..q + name_len];
                        let host = std::str::from_utf8(bytes).map_err(|_| TlsError::Invalid)?;
                        if host.is_empty() || host.len() > 253 || !valid_hostname(host) {
                            return Err(TlsError::Invalid);
                        }
                        sni = Some(host.to_ascii_lowercase());
                        sni_range = Some(q..q + name_len);
                        break;
                    }
                    q += name_len;
                }
            }
            p += elen;
        }
    }

    let (record_starts, records_total_len) = scan_records(payload);
    Ok(ClientHelloInfo {
        sni,
        sni_range,
        first_record_len: rec_end,
        record_starts,
        records_total_len,
    })
}

pub fn valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

// ---------------------------------------------------------------------------
// Decoy ClientHello builder
// ---------------------------------------------------------------------------

pub struct SplitMix64(pub u64);

impl SplitMix64 {
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    pub fn fill(&mut self, out: &mut [u8]) {
        let mut i = 0;
        while i < out.len() {
            let v = self.next().to_be_bytes();
            let n = (out.len() - i).min(8);
            out[i..i + n].copy_from_slice(&v[..n]);
            i += n;
        }
    }
}

fn push_ext(out: &mut Vec<u8>, etype: u16, data: &[u8]) {
    out.extend_from_slice(&etype.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// Build a syntactically valid TLS 1.3-capable ClientHello with the given SNI.
/// Used for decoys only; the random and key-share bytes are pseudo-random.
///
/// The message is assembled in a single buffer (one allocation) with the
/// record and handshake lengths patched in at the end.
pub fn build_client_hello(sni: &str, seed: u64) -> Vec<u8> {
    let mut rng = SplitMix64(seed ^ 0x5eed_1234_abcd_ef01);
    let host = sni.as_bytes();

    // Extensions, in wire order. Fixed sizes except for the SNI.
    const EC_POINT_FORMATS: &[u8] = &[0x01, 0x00];
    const SUPPORTED_GROUPS: &[u8] = &[0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19];
    const SIGNATURE_ALGORITHMS: &[u8] = &[
        0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01,
    ];
    const ALPN: &[u8] = &[0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'];
    const SUPPORTED_VERSIONS: &[u8] = &[0x04, 0x03, 0x04, 0x03, 0x03];
    const PSK_KEY_EXCHANGE_MODES: &[u8] = &[0x02, 0x01, 0x01];

    let exts_len = (4 + 5 + host.len()) // server_name
        + (4 + EC_POINT_FORMATS.len())
        + (4 + SUPPORTED_GROUPS.len())
        + (4 + SIGNATURE_ALGORITHMS.len())
        + (4 + ALPN.len())
        + 4 // session_ticket (empty)
        + (4 + 6 + 32) // key_share: x25519
        + (4 + SUPPORTED_VERSIONS.len())
        + (4 + PSK_KEY_EXCHANGE_MODES.len());
    let body_len = 2 + 32 // legacy_version, random
        + 1 + 32 // session id
        + 2 + 32 // cipher suites (16)
        + 2 // compression methods
        + 2 + exts_len;
    let mut out = Vec::with_capacity(5 + 4 + body_len);

    // Record header (length patched below).
    out.extend_from_slice(&[TLS_RECORD_HANDSHAKE, 0x03, 0x01, 0x00, 0x00]);
    // Handshake header: ClientHello(1), length patched below.
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);

    // legacy_version = TLS 1.2, random, session id (32 bytes, like Chrome).
    let mut random = [0u8; 32];
    rng.fill(&mut random);
    let mut sid = [0u8; 32];
    rng.fill(&mut sid);
    let mut key = [0u8; 32];
    rng.fill(&mut key);

    out.extend_from_slice(&[0x03, 0x03]);
    out.extend_from_slice(&random);
    out.push(32);
    out.extend_from_slice(&sid);

    // Cipher suites.
    let suites: [u16; 16] = [
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f,
        0x0035, 0x000a,
    ];
    out.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        out.extend_from_slice(&s.to_be_bytes());
    }
    // Compression methods: null.
    out.extend_from_slice(&[0x01, 0x00]);

    out.extend_from_slice(&(exts_len as u16).to_be_bytes());
    // server_name
    out.extend_from_slice(&0x0000u16.to_be_bytes());
    out.extend_from_slice(&((5 + host.len()) as u16).to_be_bytes());
    out.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
    out.push(0);
    out.extend_from_slice(&(host.len() as u16).to_be_bytes());
    out.extend_from_slice(host);
    push_ext(&mut out, 0x000b, EC_POINT_FORMATS);
    push_ext(&mut out, 0x000a, SUPPORTED_GROUPS);
    push_ext(&mut out, 0x000d, SIGNATURE_ALGORITHMS);
    push_ext(&mut out, 0x0010, ALPN);
    // session_ticket (empty)
    push_ext(&mut out, 0x0023, &[]);
    // key_share: x25519
    let mut ks = [0u8; 38];
    ks[..6].copy_from_slice(&[0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    ks[6..].copy_from_slice(&key);
    push_ext(&mut out, 0x0033, &ks);
    push_ext(&mut out, 0x002b, SUPPORTED_VERSIONS);
    push_ext(&mut out, 0x002d, PSK_KEY_EXCHANGE_MODES);

    debug_assert_eq!(out.len(), 5 + 4 + body_len, "ClientHello size formula drifted");
    // Patch the handshake length (3 bytes) and the record length (2 bytes).
    out[6] = ((body_len >> 16) & 0xff) as u8;
    out[7] = ((body_len >> 8) & 0xff) as u8;
    out[8] = (body_len & 0xff) as u8;
    let rec_len = (4 + body_len) as u16;
    out[3..5].copy_from_slice(&rec_len.to_be_bytes());
    out
}


/// Same as `build_client_hello` but with an over-long or malformed SNI
/// (used as an additional decoy variant that breaks naive DPI parsers).
pub fn build_client_hello_corrupt(sni: &str, seed: u64) -> Vec<u8> {
    let mut rec = build_client_hello(sni, seed);
    // Append a few junk bytes inside the record: extend record and handshake
    // lengths consistently, then add bytes that are not valid extensions.
    let extra = 24usize;
    let new_rec_len = (u16::from_be_bytes([rec[3], rec[4]]) as usize + extra) as u16;
    rec[3..5].copy_from_slice(&new_rec_len.to_be_bytes());
    let hs_len = ((rec[6] as usize) << 16) | ((rec[7] as usize) << 8) | rec[8] as usize;
    let new_hs_len = hs_len + extra;
    rec[6] = ((new_hs_len >> 16) & 0xff) as u8;
    rec[7] = ((new_hs_len >> 8) & 0xff) as u8;
    rec[8] = (new_hs_len & 0xff) as u8;
    let mut rng = SplitMix64(seed ^ 0xbad5eed);
    let mut junk = vec![0u8; extra];
    rng.fill(&mut junk);
    rec.extend_from_slice(&junk);
    rec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_and_parse_roundtrip() {
        let rec = build_client_hello("www.youtube.com", 42);
        let info = parse_client_hello(&rec).unwrap();
        assert_eq!(info.sni.as_deref(), Some("www.youtube.com"));
        let r = info.sni_range.unwrap();
        assert_eq!(&rec[r], b"www.youtube.com");
        assert_eq!(info.first_record_len, rec.len());
        assert_eq!(info.record_starts, vec![0]);
    }

    /// The decoy builder must stay byte-for-byte stable: its output is what the
    /// simulated filter and the strategy tests were written against.
    #[test]
    fn client_hello_builder_golden() {
        fn fnv(b: &[u8]) -> u64 {
            b.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &x| (h ^ x as u64).wrapping_mul(0x100_0000_01b3))
        }
        for (host, seed, len, sum) in [
            ("www.microsoft.com", 7u64, 262usize, 0x18e7_fcaf_3f2d_8e9fu64),
            ("www.youtube.com", 42, 260, 0x41d8_7b56_b297_e7e3),
            ("x.com", 0xdead_beef, 250, 0xf92f_748d_1bb4_63d0),
        ] {
            let v = build_client_hello(host, seed);
            assert_eq!(v.len(), len, "length for {host}");
            assert_eq!(fnv(&v), sum, "content for {host}/{seed}");
            assert_eq!(parse_client_hello(&v).unwrap().sni.as_deref(), Some(host));
        }
    }

    #[test]
    fn truncated_is_incomplete() {
        let rec = build_client_hello("x.com", 7);
        for cut in [1, 3, 5, 20, rec.len() - 1] {
            assert_eq!(parse_client_hello(&rec[..cut]), Err(TlsError::Incomplete), "cut={cut}");
        }
    }

    #[test]
    fn non_tls_is_not_tls() {
        assert_eq!(parse_client_hello(b"GET / HTTP/1.1\r\n"), Err(TlsError::NotTls));
        assert_eq!(parse_client_hello(&[0x16, 0x01, 0x00]), Err(TlsError::NotTls));
    }

    #[test]
    fn corrupt_length_is_invalid() {
        let mut rec = build_client_hello("x.com", 1);
        rec[6] = 0x7f;
        assert_eq!(parse_client_hello(&rec), Err(TlsError::Invalid));
    }

    #[test]
    fn invalid_sni_chars_rejected() {
        let rec = build_client_hello("bad host!", 1);
        // Builder produces it, parser must refuse it.
        assert_eq!(parse_client_hello(&rec), Err(TlsError::Invalid));
    }
}
