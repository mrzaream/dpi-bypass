//! Minimal DNS wire-format handling: query parsing, response synthesis and
//! DoH (RFC 8484) message building / parsing. No compression is emitted;
//! compression pointers are followed when parsing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_HTTPS: u16 = 65;
pub const TYPE_SVCB: u16 = 64;
pub const CLASS_IN: u16 = 1;
const MAX_POINTER_JUMPS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    Truncated,
    Invalid,
    NotQuery,
    NotResponse,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub id: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Offset just after the question section.
    pub question_end: usize,
}

impl DnsQuery {
    pub fn is_address_query(&self) -> bool {
        (self.qtype == TYPE_A || self.qtype == TYPE_AAAA) && self.qclass == CLASS_IN
    }
}

/// Encode a domain name as a sequence of length-prefixed labels ending in 0.
pub fn encode_name(name: &str) -> Result<Vec<u8>, DnsError> {
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return Err(DnsError::Invalid);
    }
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsError::Invalid);
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

/// Read a (possibly compressed) name starting at `off`, return (name, next_off).
fn read_name(msg: &[u8], off: usize) -> Result<(String, usize), DnsError> {
    let mut labels: Vec<String> = Vec::new();
    let mut p = off;
    let mut next_off = off;
    let mut jumped = false;
    let mut jumps = 0usize;
    loop {
        let b = *msg.get(p).ok_or(DnsError::Truncated)?;
        if b == 0 {
            if !jumped {
                next_off = p + 1;
            }
            break;
        }
        if b & 0xc0 == 0xc0 {
            let b2 = *msg.get(p + 1).ok_or(DnsError::Truncated)?;
            let ptr = (((b & 0x3f) as usize) << 8) | b2 as usize;
            if ptr >= msg.len() || ptr >= p {
                // Forward pointers are not allowed.
                return Err(DnsError::Invalid);
            }
            if !jumped {
                next_off = p + 2;
                jumped = true;
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return Err(DnsError::Invalid);
            }
            p = ptr;
            continue;
        }
        if b & 0xc0 != 0 {
            return Err(DnsError::Invalid);
        }
        let len = b as usize;
        if p + 1 + len > msg.len() || len > 63 {
            return Err(DnsError::Truncated);
        }
        let raw_label = &msg[p + 1..p + 1 + len];
        // Labels must be printable ASCII without dots so that the textual form
        // round-trips through `encode_name` (dots are label separators).
        if !raw_label.iter().all(|&b| (0x21..=0x7e).contains(&b) && b != b'.') {
            return Err(DnsError::Invalid);
        }
        let label = std::str::from_utf8(raw_label).map_err(|_| DnsError::Invalid)?;
        labels.push(label.to_ascii_lowercase());
        if labels.len() > 127 {
            return Err(DnsError::Invalid);
        }
        // Total textual length so far (including the separating dots).
        let total: usize = labels.iter().map(|l| l.len() + 1).sum();
        if total > 254 {
            return Err(DnsError::Invalid);
        }
        p += 1 + len;
        if !jumped {
            next_off = p;
        }
    }
    Ok((labels.join("."), next_off))
}

fn be16(b: &[u8], off: usize) -> Result<u16, DnsError> {
    Ok(u16::from_be_bytes([*b.get(off).ok_or(DnsError::Truncated)?, *b.get(off + 1).ok_or(DnsError::Truncated)?]))
}
fn be32(b: &[u8], off: usize) -> Result<u32, DnsError> {
    Ok(u32::from_be_bytes([
        *b.get(off).ok_or(DnsError::Truncated)?,
        *b.get(off + 1).ok_or(DnsError::Truncated)?,
        *b.get(off + 2).ok_or(DnsError::Truncated)?,
        *b.get(off + 3).ok_or(DnsError::Truncated)?,
    ]))
}

/// Parse a DNS query message (QR=0, OPCODE=0, exactly one question).
pub fn parse_query(msg: &[u8]) -> Result<DnsQuery, DnsError> {
    if msg.len() < 12 {
        return Err(DnsError::Truncated);
    }
    let flags = be16(msg, 2)?;
    if flags & 0x8000 != 0 {
        return Err(DnsError::NotQuery);
    }
    if (flags >> 11) & 0x0f != 0 {
        return Err(DnsError::Invalid);
    }
    let qdcount = be16(msg, 4)?;
    if qdcount != 1 {
        return Err(DnsError::Invalid);
    }
    let id = be16(msg, 0)?;
    let (qname, after) = read_name(msg, 12)?;
    if qname.is_empty() || qname.len() > 253 {
        return Err(DnsError::Invalid);
    }
    let qtype = be16(msg, after)?;
    let qclass = be16(msg, after + 2)?;
    Ok(DnsQuery {
        id,
        qname,
        qtype,
        qclass,
        question_end: after + 4,
    })
}

/// Build a DNS wire query for DoH (RFC 8484) with EDNS0 UDP 4096.
pub fn build_query(qname: &str, qtype: u16, id: u16) -> Result<Vec<u8>, DnsError> {
    let name = encode_name(qname)?;
    let mut m = Vec::with_capacity(12 + name.len() + 4 + 11);
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    m.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    m.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    m.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    m.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT (OPT)
    m.extend_from_slice(&name);
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&CLASS_IN.to_be_bytes());
    // EDNS OPT pseudo-RR: root, type 41, class 4096, ttl 0, rdlen 0.
    m.push(0);
    m.extend_from_slice(&41u16.to_be_bytes());
    m.extend_from_slice(&4096u16.to_be_bytes());
    m.extend_from_slice(&0u32.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    Ok(m)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResponse {
    pub id: u16,
    pub rcode: u8,
    pub ips: Vec<IpAddr>,
    pub min_ttl: u32,
}

const MAX_ANSWERS: usize = 64;

/// Parse a DNS response message and collect A/AAAA answers.
pub fn parse_response(msg: &[u8]) -> Result<DnsResponse, DnsError> {
    if msg.len() < 12 {
        return Err(DnsError::Truncated);
    }
    let flags = be16(msg, 2)?;
    if flags & 0x8000 == 0 {
        return Err(DnsError::NotResponse);
    }
    let id = be16(msg, 0)?;
    let rcode = (flags & 0x000f) as u8;
    let qdcount = be16(msg, 4)? as usize;
    let ancount = be16(msg, 6)? as usize;
    let mut p = 12usize;
    for _ in 0..qdcount {
        let (_, after) = read_name(msg, p)?;
        p = after + 4;
        if p > msg.len() {
            return Err(DnsError::Truncated);
        }
    }
    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    let answers = ancount.min(MAX_ANSWERS);
    for _ in 0..answers {
        let (_, after) = read_name(msg, p)?;
        p = after;
        let rtype = be16(msg, p)?;
        let _rclass = be16(msg, p + 2)?;
        let ttl = be32(msg, p + 4)?;
        let rdlen = be16(msg, p + 8)? as usize;
        p += 10;
        if p + rdlen > msg.len() {
            return Err(DnsError::Truncated);
        }
        if rtype == TYPE_A && rdlen == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(msg[p], msg[p + 1], msg[p + 2], msg[p + 3])));
            min_ttl = min_ttl.min(ttl);
        } else if rtype == TYPE_AAAA && rdlen == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&msg[p..p + 16]);
            ips.push(IpAddr::V6(Ipv6Addr::from(b)));
            min_ttl = min_ttl.min(ttl);
        }
        p += rdlen;
    }
    if min_ttl == u32::MAX {
        min_ttl = 0;
    }
    Ok(DnsResponse { id, rcode, ips, min_ttl })
}

/// Build the DNS response message for `query_msg` using `ips`.
/// Only addresses matching the query family are included; if none match, the
/// response is NXDOMAIN (rcode 3) with zero answers.
pub fn build_response(query_msg: &[u8], query: &DnsQuery, ips: &[IpAddr], ttl: u32) -> Vec<u8> {
    let want_v4 = query.qtype == TYPE_A;
    let answers: Vec<IpAddr> = ips
        .iter()
        .copied()
        .filter(|ip| (want_v4 && ip.is_ipv4()) || (!want_v4 && ip.is_ipv6()))
        .collect();
    let rcode: u16 = if answers.is_empty() { 3 } else { 0 };
    let mut m = Vec::with_capacity(64 + answers.len() * 16);
    m.extend_from_slice(&query.id.to_be_bytes());
    m.extend_from_slice(&(0x8180u16 | rcode).to_be_bytes()); // QR, RD+RA
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    // Echo question (preserve the exact encoded question bytes).
    let qbytes = query_msg.get(12..query.question_end).unwrap_or(&[]);
    m.extend_from_slice(qbytes);
    // If we could not echo the question (malformed), synthesize from qname.
    if qbytes.is_empty() {
        if let Ok(n) = encode_name(&query.qname) {
            m.extend_from_slice(&n);
            m.extend_from_slice(&query.qtype.to_be_bytes());
            m.extend_from_slice(&query.qclass.to_be_bytes());
        }
    }
    for ip in answers {
        // Answer name: compression pointer to the question name at offset 12.
        m.extend_from_slice(&[0xc0, 0x0c]);
        match ip {
            IpAddr::V4(v4) => {
                m.extend_from_slice(&TYPE_A.to_be_bytes());
                m.extend_from_slice(&CLASS_IN.to_be_bytes());
                m.extend_from_slice(&ttl.to_be_bytes());
                m.extend_from_slice(&4u16.to_be_bytes());
                m.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                m.extend_from_slice(&TYPE_AAAA.to_be_bytes());
                m.extend_from_slice(&CLASS_IN.to_be_bytes());
                m.extend_from_slice(&ttl.to_be_bytes());
                m.extend_from_slice(&16u16.to_be_bytes());
                m.extend_from_slice(&v6.octets());
            }
        }
    }
    m
}

/// Addresses considered bogus/poisoned when returned by a resolver.
pub fn is_suspicious_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT
                || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Turn a raw DoH wire response into a wire response suitable for answering
/// `query`: the ID is rewritten to the client's, and for A/AAAA queries the
/// answer set is rebuilt (clean minimal packet, TTL clamped to 30..=300 s).
/// Returns None when the response cannot answer the query (wrong question,
/// NXDOMAIN/SERVFAIL, no addresses) so the caller can fall back to the system
/// resolver.
pub fn adapt_doh_response(query_msg: &[u8], query: &DnsQuery, doh_wire: &[u8]) -> Option<Vec<u8>> {
    let resp = parse_response(doh_wire).ok()?;
    if resp.rcode != 0 {
        return None;
    }
    if query.qtype == TYPE_A || query.qtype == TYPE_AAAA {
        let ips: Vec<IpAddr> = resp
            .ips
            .into_iter()
            .filter(|ip| (query.qtype == TYPE_A && ip.is_ipv4()) || (query.qtype == TYPE_AAAA && ip.is_ipv6()))
            .collect();
        if ips.is_empty() {
            return None;
        }
        let ttl = resp.min_ttl.clamp(30, 300);
        return Some(build_response(query_msg, query, &ips, ttl));
    }
    // Other record types (HTTPS/SVCB/CNAME...): verify the response echoes the
    // same question and pass it through with the client's query ID.
    if doh_wire.len() < 12 || doh_wire.len() > 4096 {
        return None;
    }
    let same_question = {
        let want = query_msg.get(12..query.question_end)?;
        let got = doh_wire.get(12..)?.get(..want.len().saturating_sub(12));
        let _ = got;
        // Compare against the question bytes inside the DoH response: parse the
        // response's first question via parse_query with the response bytes as
        // a query message (the header layout is identical up to the question).
        match parse_query(doh_wire) {
            Ok(q) => q.qname == query.qname && q.qtype == query.qtype && q.question_end == query.question_end,
            Err(_) => false,
        }
    };
    if !same_question {
        return None;
    }
    let mut out = doh_wire.to_vec();
    out[0..2].copy_from_slice(&query.id.to_be_bytes());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_roundtrip() {
        let q = build_query("www.youtube.com", TYPE_A, 0x1234).unwrap();
        let parsed = parse_query(&q).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.qname, "www.youtube.com");
        assert_eq!(parsed.qtype, TYPE_A);
        assert!(parsed.is_address_query());
    }

    #[test]
    fn build_and_parse_response() {
        let q = build_query("x.com", TYPE_A, 7).unwrap();
        let qi = parse_query(&q).unwrap();
        let ips = vec![IpAddr::V4(Ipv4Addr::new(104, 244, 48, 1))];
        let r = build_response(&q, &qi, &ips, 300);
        let pr = parse_response(&r).unwrap();
        assert_eq!(pr.id, 7);
        assert_eq!(pr.rcode, 0);
        assert_eq!(pr.ips, ips);
    }

    #[test]
    fn nxdomain_when_no_family_match() {
        let q = build_query("x.com", TYPE_AAAA, 8).unwrap();
        let qi = parse_query(&q).unwrap();
        let r = build_response(&q, &qi, &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))], 60);
        let pr = parse_response(&r).unwrap();
        assert_eq!(pr.rcode, 3);
        assert!(pr.ips.is_empty());
    }

    #[test]
    fn rejects_pointers_and_truncation() {
        // Pointer loop must be rejected.
        let mut bad = vec![0u8; 12];
        bad[5] = 1; // qdcount=1
        bad.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        assert!(parse_query(&bad).is_err());
        let q = build_query("a.b", TYPE_A, 1).unwrap();
        // Everything before the end of the question section must fail.
        let question_end = parse_query(&q).unwrap().question_end;
        for cut in 0..question_end {
            assert!(parse_query(&q[..cut]).is_err(), "cut={cut}");
        }
        assert!(parse_query(&q[..question_end]).is_ok());
    }

    #[test]
    fn suspicious_ips() {
        assert!(is_suspicious_ip("127.0.0.1".parse().unwrap()));
        assert!(is_suspicious_ip("10.10.34.35".parse().unwrap()));
        assert!(is_suspicious_ip("0.0.0.0".parse().unwrap()));
        assert!(!is_suspicious_ip("142.250.185.78".parse().unwrap()));
    }
}
