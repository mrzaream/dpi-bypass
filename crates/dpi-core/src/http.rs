//! HTTP/1.x request header inspection: Host extraction, length-preserving
//! Host variations, and safe prefix detection for segmented requests.

use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    NotHttp,
    Incomplete,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestInfo {
    /// Request method (uppercase ASCII).
    pub method: String,
    /// Host header value without port, lowercased.
    pub host: String,
    /// Range of the header name ("Host") bytes inside the payload.
    pub host_name_range: Range<usize>,
    /// Range of the header value (trimmed) inside the payload, including port if any.
    pub host_value_range: Range<usize>,
    /// Offset just after the blank line terminating the header block.
    pub header_end: usize,
}

const METHODS: [&str; 9] = [
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE",
];

/// Returns true if the buffer starts with a prefix of a known HTTP method
/// followed by a space (or is too short to tell yet).
pub fn looks_like_http_prefix(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    // Max method length + space.
    let head = &payload[..payload.len().min(16)];
    // If a space is present, check the token before it.
    if let Some(sp) = head.iter().position(|&b| b == b' ') {
        let tok = &head[..sp];
        return METHODS.iter().any(|m| m.as_bytes() == tok);
    }
    // No space yet: must be a prefix of some method (only uppercase letters).
    head.iter().all(|b| b.is_ascii_uppercase())
        && METHODS.iter().any(|m| m.as_bytes().starts_with(head) || head.starts_with(m.as_bytes()))
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// Parse the header block of an HTTP request.
pub fn parse_http_request(payload: &[u8]) -> Result<HttpRequestInfo, HttpError> {
    if !looks_like_http_prefix(payload) {
        return Err(HttpError::NotHttp);
    }
    let Some(end) = find_subslice(payload, b"\r\n\r\n") else {
        return if payload.len() < 16384 {
            Err(HttpError::Incomplete)
        } else {
            Err(HttpError::Invalid)
        };
    };
    let line_end = find_subslice(&payload[..end], b"\r\n").ok_or(HttpError::Invalid)?;
    let request_line = &payload[..line_end];
    let sp1 = request_line.iter().position(|&b| b == b' ').ok_or(HttpError::Invalid)?;
    let method = std::str::from_utf8(&request_line[..sp1]).map_err(|_| HttpError::Invalid)?;
    if !METHODS.contains(&method) {
        return Err(HttpError::NotHttp);
    }
    // Version token must be HTTP/1.x for host-variation strategies.
    let rest = &request_line[sp1 + 1..];
    let sp2 = rest.iter().position(|&b| b == b' ').ok_or(HttpError::Invalid)?;
    let version = &rest[sp2 + 1..];
    if !version.starts_with(b"HTTP/1.") {
        return Err(HttpError::NotHttp);
    }

    let mut host: Option<(Range<usize>, Range<usize>)> = None;
    let mut pos = line_end + 2;
    while pos < end {
        let Some(rel) = find_subslice(&payload[pos..end + 2], b"\r\n") else {
            break;
        };
        let line_end2 = pos + rel;
        let line = &payload[pos..line_end2];
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            if eq_ignore_case(name, b"host") {
                let mut vstart = colon + 1;
                while vstart < line.len() && (line[vstart] == b' ' || line[vstart] == b'\t') {
                    vstart += 1;
                }
                let mut vend = line.len();
                while vend > vstart && (line[vend - 1] == b' ' || line[vend - 1] == b'\t') {
                    vend -= 1;
                }
                if vend <= vstart {
                    return Err(HttpError::Invalid);
                }
                host = Some((pos..pos + colon, pos + vstart..pos + vend));
                break;
            }
        }
        pos = line_end2 + 2;
    }
    let Some((name_range, value_range)) = host else {
        // HTTP/1.0 requests without Host, or CONNECT/absolute-form: treat as
        // not eligible for HTTP strategies (TLS strategies never match anyway).
        return Err(HttpError::NotHttp);
    };
    let value = &payload[value_range.clone()];
    let value_str = std::str::from_utf8(value).map_err(|_| HttpError::Invalid)?;
    let hostname = value_str.split(':').next().unwrap_or("").trim().trim_end_matches('.');
    if hostname.is_empty() || hostname.len() > 253 || !crate::tls::valid_hostname(hostname) {
        return Err(HttpError::Invalid);
    }
    Ok(HttpRequestInfo {
        method: method.to_string(),
        host: hostname.to_ascii_lowercase(),
        host_name_range: name_range,
        host_value_range: value_range,
        header_end: end + 4,
    })
}

/// Length-preserving Host header variation: randomises the case of the header
/// name and of the host name (both are case-insensitive per RFC 7230 / DNS).
/// Length is never changed, so TCP sequence numbers for the rest of the
/// connection remain valid.
///
/// Returns true if the payload was modified.
pub fn apply_host_case_variation(payload: &mut [u8], info: &HttpRequestInfo, seed: u64) -> bool {
    let mut rng = crate::tls::SplitMix64(seed ^ 0x40a7_1234_5678_9abc);
    let mut changed = false;
    // Header name: mixed case (e.g. "hOsT"), first letter always flipped so
    // the output is guaranteed to differ from the literal "Host".
    for (i, b) in payload[info.host_name_range.clone()].iter_mut().enumerate() {
        if b.is_ascii_alphabetic() {
            let want_upper = if i == 0 { !b.is_ascii_uppercase() } else { (rng.next() >> 63) != 0 };
            if want_upper != b.is_ascii_uppercase() {
                *b = if want_upper { b.to_ascii_uppercase() } else { b.to_ascii_lowercase() };
                changed = true;
            }
        }
    }
    // Host value (before any :port): randomise case per char, first flipped.
    for (i, b) in payload[info.host_value_range.clone()].iter_mut().enumerate() {
        if *b == b':' {
            break;
        }
        if b.is_ascii_alphabetic() {
            let want_upper = if i == 0 { !b.is_ascii_uppercase() } else { (rng.next() >> 63) != 0 };
            if want_upper != b.is_ascii_uppercase() {
                *b = if want_upper { b.to_ascii_uppercase() } else { b.to_ascii_lowercase() };
                changed = true;
            }
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQ: &[u8] = b"GET /watch?v=abc HTTP/1.1\r\nHost: www.youtube.com\r\nUser-Agent: x\r\nAccept: */*\r\n\r\n";

    #[test]
    fn parses_host() {
        let info = parse_http_request(REQ).unwrap();
        assert_eq!(info.method, "GET");
        assert_eq!(info.host, "www.youtube.com");
        assert_eq!(&REQ[info.host_name_range.clone()], b"Host");
        assert_eq!(&REQ[info.host_value_range.clone()], b"www.youtube.com");
        assert_eq!(info.header_end, REQ.len());
    }

    #[test]
    fn incomplete_and_not_http() {
        assert_eq!(parse_http_request(&REQ[..30]), Err(HttpError::Incomplete));
        assert_eq!(parse_http_request(b"GET"), Err(HttpError::Incomplete));
        assert_eq!(parse_http_request(b"\x16\x03\x01\x00\x10hello"), Err(HttpError::NotHttp));
        assert_eq!(parse_http_request(b"GARBAGE / HTTP/1.1\r\nHost: a\r\n\r\n"), Err(HttpError::NotHttp));
    }

    #[test]
    fn case_variation_preserves_length_and_semantics() {
        let mut pkt = REQ.to_vec();
        let info = parse_http_request(&pkt).unwrap();
        assert!(apply_host_case_variation(&mut pkt, &info, 99));
        assert_eq!(pkt.len(), REQ.len());
        let info2 = parse_http_request(&pkt).unwrap();
        assert_eq!(info2.host, "www.youtube.com");
        assert_ne!(&pkt[info.host_name_range.clone()], b"Host");
    }

    #[test]
    fn host_with_port() {
        let req = b"POST /x HTTP/1.1\r\nhost:  X.com:443  \r\n\r\n";
        let info = parse_http_request(req).unwrap();
        assert_eq!(info.host, "x.com");
        assert_eq!(&req[info.host_value_range.clone()], b"X.com:443");
    }
}
