//! Minimal, defensive IPv4/IPv6 + TCP/UDP parsing, checksums and packet building.
//!
//! Only what the DPI desync engine needs is implemented. Every accessor validates
//! lengths against the supplied buffer; malformed input produces `ParseError`
//! instead of panicking.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_URG: u8 = 0x20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Buffer is shorter than the headers claim.
    Truncated,
    /// Not IPv4/IPv6, or unsupported IP version.
    BadVersion,
    /// Header length fields are inconsistent.
    BadHeader,
    /// Non-initial fragment: no transport header to inspect.
    Fragment,
    /// Protocol other than TCP/UDP.
    UnsupportedProtocol,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInfo {
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    /// TCP header length in bytes (data offset * 4), relative to the L4 start.
    pub header_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpInfo {
    /// UDP header length, always 8.
    pub header_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketInfo {
    pub version: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    pub ttl: u8,
    /// Offset of the transport header inside the raw packet.
    pub l4_offset: usize,
    /// Offset of the transport payload inside the raw packet.
    pub payload_offset: usize,
    /// Total length of the IP packet (as declared by the IP header).
    pub total_len: usize,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp: Option<TcpInfo>,
    pub udp: Option<UdpInfo>,
    /// True if this is an IP fragment (only the first fragment gets a transport header).
    pub fragmented: bool,
}

impl PacketInfo {
    pub fn payload<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        raw.get(self.payload_offset..self.total_len).unwrap_or(&[])
    }

    pub fn l4<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        raw.get(self.l4_offset..self.total_len).unwrap_or(&[])
    }

    pub fn payload_len(&self) -> usize {
        self.total_len.saturating_sub(self.payload_offset)
    }
}

fn be16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

fn be32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *b.get(off)?,
        *b.get(off + 1)?,
        *b.get(off + 2)?,
        *b.get(off + 3)?,
    ]))
}

/// Parse an IPv4 or IPv6 packet containing TCP or UDP.
pub fn parse_packet(raw: &[u8]) -> Result<PacketInfo, ParseError> {
    let first = *raw.first().ok_or(ParseError::Truncated)?;
    match first >> 4 {
        4 => parse_ipv4(raw),
        6 => parse_ipv6(raw),
        _ => Err(ParseError::BadVersion),
    }
}

fn parse_ipv4(raw: &[u8]) -> Result<PacketInfo, ParseError> {
    if raw.len() < 20 {
        return Err(ParseError::Truncated);
    }
    let ihl = ((raw[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > raw.len() {
        return Err(ParseError::BadHeader);
    }
    let total_len = be16(raw, 2).ok_or(ParseError::Truncated)? as usize;
    if total_len < ihl {
        return Err(ParseError::BadHeader);
    }
    if total_len > raw.len() {
        return Err(ParseError::Truncated);
    }
    let frag_field = be16(raw, 6).ok_or(ParseError::Truncated)?;
    let frag_offset = (frag_field & 0x1fff) as usize;
    let more_fragments = frag_field & 0x2000 != 0;
    let protocol = raw[9];
    let ttl = raw[8];
    let src = IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]));
    if protocol != IPPROTO_TCP && protocol != IPPROTO_UDP {
        return Err(ParseError::UnsupportedProtocol);
    }
    if frag_offset != 0 {
        // Non-initial fragment: no ports, cannot be parsed or modified safely.
        return Err(ParseError::Fragment);
    }
    parse_l4(raw, total_len, ihl, protocol, ttl, src, dst, more_fragments)
}

fn parse_ipv6(raw: &[u8]) -> Result<PacketInfo, ParseError> {
    if raw.len() < 40 {
        return Err(ParseError::Truncated);
    }
    let payload_len = be16(raw, 4).ok_or(ParseError::Truncated)? as usize;
    let total_len = 40 + payload_len;
    if total_len > raw.len() {
        return Err(ParseError::Truncated);
    }
    let hop_limit = raw[7];
    let mut next = raw[6];
    let mut off = 40usize;
    let mut fragmented = false;
    // Walk a bounded number of extension headers.
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                // Hop-by-hop, routing, destination options.
                if off + 2 > total_len {
                    return Err(ParseError::Truncated);
                }
                let hdr_len = (raw[off + 1] as usize + 1) * 8;
                if off + hdr_len > total_len {
                    return Err(ParseError::BadHeader);
                }
                next = raw[off];
                off += hdr_len;
            }
            44 => {
                // Fragment header (8 bytes).
                if off + 8 > total_len {
                    return Err(ParseError::Truncated);
                }
                let frag = be16(raw, off + 2).ok_or(ParseError::Truncated)?;
                let frag_off = frag >> 3;
                let mf = frag & 0x0001 != 0;
                if frag_off != 0 {
                    return Err(ParseError::Fragment);
                }
                fragmented = mf;
                next = raw[off];
                off += 8;
            }
            51 => {
                // Authentication header.
                if off + 2 > total_len {
                    return Err(ParseError::Truncated);
                }
                let hdr_len = (raw[off + 1] as usize + 2) * 4;
                if off + hdr_len > total_len {
                    return Err(ParseError::BadHeader);
                }
                next = raw[off];
                off += hdr_len;
            }
            _ => break,
        }
    }
    if next != IPPROTO_TCP && next != IPPROTO_UDP {
        return Err(ParseError::UnsupportedProtocol);
    }
    let mut src_b = [0u8; 16];
    let mut dst_b = [0u8; 16];
    src_b.copy_from_slice(&raw[8..24]);
    dst_b.copy_from_slice(&raw[24..40]);
    let src = IpAddr::V6(Ipv6Addr::from(src_b));
    let dst = IpAddr::V6(Ipv6Addr::from(dst_b));
    let info = parse_l4(raw, total_len, off, next, hop_limit, src, dst, fragmented)?;
    Ok(info)
}

#[allow(clippy::too_many_arguments)]
fn parse_l4(
    raw: &[u8],
    total_len: usize,
    l4_offset: usize,
    protocol: u8,
    ttl: u8,
    src: IpAddr,
    dst: IpAddr,
    fragmented: bool,
) -> Result<PacketInfo, ParseError> {
    let l4_len = total_len.saturating_sub(l4_offset);
    match protocol {
        IPPROTO_TCP => {
            if l4_len < 20 {
                return Err(ParseError::Truncated);
            }
            let src_port = be16(raw, l4_offset).ok_or(ParseError::Truncated)?;
            let dst_port = be16(raw, l4_offset + 2).ok_or(ParseError::Truncated)?;
            let seq = be32(raw, l4_offset + 4).ok_or(ParseError::Truncated)?;
            let ack = be32(raw, l4_offset + 8).ok_or(ParseError::Truncated)?;
            let doff = (raw[l4_offset + 12] >> 4) as usize * 4;
            if doff < 20 || doff > l4_len {
                return Err(ParseError::BadHeader);
            }
            let flags = raw[l4_offset + 13];
            Ok(PacketInfo {
                version: if raw[0] >> 4 == 6 { 6 } else { 4 },
                src,
                dst,
                protocol,
                ttl,
                l4_offset,
                payload_offset: l4_offset + doff,
                total_len,
                src_port,
                dst_port,
                tcp: Some(TcpInfo {
                    seq,
                    ack,
                    flags,
                    header_len: doff,
                }),
                udp: None,
                fragmented,
            })
        }
        IPPROTO_UDP => {
            if l4_len < 8 {
                return Err(ParseError::Truncated);
            }
            let src_port = be16(raw, l4_offset).ok_or(ParseError::Truncated)?;
            let dst_port = be16(raw, l4_offset + 2).ok_or(ParseError::Truncated)?;
            let udp_len = be16(raw, l4_offset + 4).ok_or(ParseError::Truncated)? as usize;
            if udp_len < 8 || udp_len > l4_len {
                return Err(ParseError::BadHeader);
            }
            Ok(PacketInfo {
                version: if raw[0] >> 4 == 6 { 6 } else { 4 },
                src,
                dst,
                protocol,
                ttl,
                l4_offset,
                payload_offset: l4_offset + 8,
                // For UDP honour the UDP length field (may be shorter than IP payload).
                total_len: l4_offset + udp_len,
                src_port,
                dst_port,
                tcp: None,
                udp: Some(UdpInfo { header_len: 8 }),
                fragmented,
            })
        }
        _ => Err(ParseError::UnsupportedProtocol),
    }
}

// ---------------------------------------------------------------------------
// Checksums
// ---------------------------------------------------------------------------

/// One's-complement sum folding helper.
pub fn fold_checksum(sum: u32) -> u16 {
    fold_u64(sum as u64)
}

#[inline]
fn fold_u64(mut sum: u64) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Add the 16-bit big-endian words of `data` to `sum`. Eight bytes are
/// consumed per step (one mask/add pair instead of eight loads and shifts);
/// the result is bit-for-bit identical to the byte-wise definition, including
/// the odd trailing byte which is padded on the right (`byte << 8`).
#[inline]
fn sum_bytes(mut sum: u64, data: &[u8]) -> u64 {
    // Whole 64-bit words. Four u16 words per word: add the two in even
    // positions and the two in odd positions without crossing a 32-bit half,
    // then add the halves. Each half is at most 0x1FFFE, so no carry escapes.
    let mut words = data.chunks_exact(8);
    for c in &mut words {
        let w = u64::from_be_bytes(c.try_into().unwrap());
        let even = w & 0x0000_FFFF_0000_FFFF;
        let odd = (w >> 16) & 0x0000_FFFF_0000_FFFF;
        let pairs = even + odd;
        // Each half is a 17-bit sum (0x1FFFE at most), hence the 0x1FFFF mask.
        sum += (pairs & 0x1_FFFF) + (pairs >> 32);
    }
    let rest = words.remainder();
    let mut i = 0;
    while i + 1 < rest.len() {
        sum += u16::from_be_bytes([rest[i], rest[i + 1]]) as u64;
        i += 2;
    }
    if i < rest.len() {
        sum += (rest[i] as u64) << 8;
    }
    sum
}

pub fn checksum(data: &[u8]) -> u16 {
    fold_u64(sum_bytes(0, data))
}

/// TCP/UDP checksum over pseudo-header + segment (whose checksum field is
/// zeroed). Allocation-free: the pseudo-header words are summed directly
/// instead of being materialised in a temporary buffer.
pub fn l4_checksum(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> u16 {
    // The pseudo-header is 8 (IPv4) or 40 (IPv6) bytes: whole words, so it can
    // be summed with the same word-wise helper as the segment itself.
    let mut sum = 0u64;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let pseudo = [
                s.octets()[0], s.octets()[1], s.octets()[2], s.octets()[3], d.octets()[0], d.octets()[1], d.octets()[2], d.octets()[3],
            ];
            sum = sum_bytes(sum, &pseudo);
            sum += protocol as u64;
            sum += segment.len() as u64;
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            sum = sum_bytes(sum, &s.octets());
            sum = sum_bytes(sum, &d.octets());
            sum += (segment.len() as u64 >> 16) + (segment.len() as u64 & 0xffff);
            sum += protocol as u64;
        }
        _ => {}
    }
    fold_u64(sum_bytes(sum, segment))
}

fn ipv4_header_checksum(header: &mut [u8]) {
    if header.len() < 20 {
        return;
    }
    header[10] = 0;
    header[11] = 0;
    let c = checksum(header);
    header[10..12].copy_from_slice(&c.to_be_bytes());
}

// ---------------------------------------------------------------------------
// Construction of modified packets
// ---------------------------------------------------------------------------

/// Build a TCP packet for the same connection as `template_raw` carrying
/// `payload` at sequence number `seq`, with the given TCP flags and TTL.
///
/// Checksums are always fully computed. When `bad_checksum` is true the TCP
/// checksum is deliberately corrupted (the service then tells WinDivert that
/// the checksum is not valid so the driver does not fix or verify it).
pub fn build_tcp_segment(
    info: &PacketInfo,
    template_raw: &[u8],
    payload: &[u8],
    seq: u32,
    flags: u8,
    ttl: u8,
    bad_checksum: bool,
) -> Option<Vec<u8>> {
    let tcp = info.tcp?;
    if template_raw.len() < info.payload_offset {
        return None;
    }
    let tcp_hdr_len = tcp.header_len;
    if !(20..=60).contains(&tcp_hdr_len) {
        return None;
    }
    let l4_len = tcp_hdr_len + payload.len();
    if l4_len > 65535 - 60 {
        return None;
    }
    let ip_hdr_len = info.l4_offset;
    let ext_len = ip_hdr_len - if info.version == 6 { 40 } else { 0 };
    let mut out = Vec::with_capacity(ip_hdr_len + l4_len);
    out.extend_from_slice(&template_raw[..ip_hdr_len]);
    match (info.version, info.src, info.dst) {
        (4, IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total = (ip_hdr_len + l4_len) as u16;
            out[2..4].copy_from_slice(&total.to_be_bytes());
            out[8] = ttl;
            // Vary the IP id for generated segments so they are distinct packets.
            let id = u16::from_be_bytes([out[4], out[5]]).wrapping_add(1);
            out[4..6].copy_from_slice(&id.to_be_bytes());
            ipv4_header_checksum(&mut out[..ip_hdr_len]);
            let _ = (src, dst);
        }
        (6, IpAddr::V6(_), IpAddr::V6(_)) => {
            let plen = (ext_len + l4_len) as u16;
            out[4..6].copy_from_slice(&plen.to_be_bytes());
            out[7] = ttl;
        }
        _ => return None,
    }

    // TCP header: copy template header (options preserved), rewrite seq/flags.
    let mut tcp_hdr = [0u8; 60];
    tcp_hdr[..tcp_hdr_len].copy_from_slice(&template_raw[info.l4_offset..info.l4_offset + tcp_hdr_len]);
    tcp_hdr[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp_hdr[13] = flags & 0x3f;
    tcp_hdr[16] = 0;
    tcp_hdr[17] = 0;
    out.extend_from_slice(&tcp_hdr[..tcp_hdr_len]);
    out.extend_from_slice(payload);

    let seg_start = out.len() - l4_len;
    let mut c = l4_checksum(info.src, info.dst, IPPROTO_TCP, &out[seg_start..]);
    if bad_checksum {
        // Deliberately wrong: flip every bit (guaranteed non-zero invalid value
        // is not strictly guaranteed, but a complement of a valid checksum
        // differs unless it was 0xffff; cover that corner too).
        c = if c == 0xffff { 0x0001 } else { c ^ 0xffff };
    }
    out[seg_start + 16..seg_start + 18].copy_from_slice(&c.to_be_bytes());
    Some(out)
}

/// Build an inbound UDP packet that is the reply to `query_raw` (addresses and
/// ports swapped) carrying `payload`.
pub fn build_udp_reply(query_info: &PacketInfo, query_raw: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    let udp = query_info.udp?;
    if query_raw.len() < query_info.l4_offset + 8 {
        return None;
    }
    let l4_len = udp.header_len + payload.len();
    if l4_len > 65507 {
        return None;
    }
    let ip_hdr_len = query_info.l4_offset;
    let ext_len = ip_hdr_len - if query_info.version == 6 { 40 } else { 0 };
    let mut out = Vec::with_capacity(ip_hdr_len + l4_len);
    out.extend_from_slice(&query_raw[..ip_hdr_len]);
    match (query_info.version, query_info.src, query_info.dst) {
        (4, IpAddr::V4(src), IpAddr::V4(dst)) => {
            // Swap addresses.
            out[12..16].copy_from_slice(&dst.octets());
            out[16..20].copy_from_slice(&src.octets());
            let total = (ip_hdr_len + l4_len) as u16;
            out[2..4].copy_from_slice(&total.to_be_bytes());
            out[8] = 64;
            ipv4_header_checksum(&mut out[..ip_hdr_len]);
        }
        (6, IpAddr::V6(src), IpAddr::V6(dst)) => {
            out[8..24].copy_from_slice(&dst.octets());
            out[24..40].copy_from_slice(&src.octets());
            let plen = (ext_len + l4_len) as u16;
            out[4..6].copy_from_slice(&plen.to_be_bytes());
            out[7] = 64;
        }
        _ => return None,
    }
    // Swapped UDP header.
    let mut udp_hdr = [0u8; 8];
    udp_hdr[0..2].copy_from_slice(&query_info.dst_port.to_be_bytes());
    udp_hdr[2..4].copy_from_slice(&query_info.src_port.to_be_bytes());
    udp_hdr[4..6].copy_from_slice(&(l4_len as u16).to_be_bytes());
    out.extend_from_slice(&udp_hdr);
    out.extend_from_slice(payload);

    let seg_start = out.len() - l4_len;
    // Reply goes from dst -> src.
    let mut c = l4_checksum(query_info.dst, query_info.src, IPPROTO_UDP, &out[seg_start..]);
    if c == 0 {
        c = 0xffff;
    }
    out[seg_start + 6..seg_start + 8].copy_from_slice(&c.to_be_bytes());
    Some(out)
}

// ---------------------------------------------------------------------------
// Fingerprints used to recognise our own injected packets when they are
// captured again by the outbound WinDivert filter.
// ---------------------------------------------------------------------------

/// Canonical fingerprint of a packet with checksum fields zeroed, so
/// driver-side checksum recalculation does not change the fingerprint.
/// Streaming and allocation-free: the two checksum fields are fed to the
/// hash as zeros instead of copying the whole packet into a temporary buffer.
pub fn canonical_fingerprint(raw: &[u8]) -> Option<u128> {
    let info = parse_packet(raw).ok()?;
    Some(canonical_fingerprint_with_info(raw, &info))
}

/// Same value as [`canonical_fingerprint`], reusing an already-parsed header.
pub fn canonical_fingerprint_with_info(raw: &[u8], info: &PacketInfo) -> u128 {
    let end = info.total_len.min(raw.len());
    let ip_cks = if info.version == 4 && end >= 12 { Some(10usize) } else { None };
    let l4_cks = match info.protocol {
        IPPROTO_TCP => Some(info.l4_offset + 16),
        IPPROTO_UDP => Some(info.l4_offset + 6),
        _ => None,
    }
    .filter(|&o| o + 2 <= end);
    let zeros = [0u8; 2];
    let mut h = Fingerprint::new();
    let mut pos = 0usize;
    for cks in [ip_cks, l4_cks].into_iter().flatten() {
        if cks < pos {
            continue;
        }
        h.update(&raw[pos..cks]);
        h.update(&zeros);
        pos = cks + 2;
    }
    h.update(&raw[pos..end]);
    h.update(&(end as u32).to_be_bytes());
    h.finish()
}

/// Mix one 64-bit word into `h` (multiply-xor-shift, one dependent
/// multiplication per word).
#[inline]
fn mix_word(mut h: u64, w: u64) -> u64 {
    h ^= w;
    h = h.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h ^ h >> 29
}

#[inline]
fn octets_to_u64(b: &[u8]) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(b);
    u64::from_ne_bytes(w)
}

/// Cheap 64-bit "location" of a packet: addresses, ports, TCP sequence
/// number, total length and protocol. The engine records it for every
/// injected packet and checks it first, so an ordinary captured packet —
/// whose location was never registered — skips the full-packet fingerprint
/// (and its per-byte hashing) entirely. A collision only costs one extra
/// fingerprint comparison; it can never cause a false match.
pub fn packet_location_key(info: &PacketInfo) -> u64 {
    let mut h = 0x243f_6a88_85a3_08d3u64;
    match (info.src, info.dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            h = mix_word(h, u32::from(s) as u64);
            h = mix_word(h, u32::from(d) as u64);
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let so = s.octets();
            let do_ = d.octets();
            h = mix_word(h, octets_to_u64(&so[8..]));
            h = mix_word(h, octets_to_u64(&so[..8]));
            h = mix_word(h, octets_to_u64(&do_[8..]));
            h = mix_word(h, octets_to_u64(&do_[..8]));
        }
        _ => {}
    }
    h = mix_word(h, (info.src_port as u64) << 16 | info.dst_port as u64);
    if let Some(t) = info.tcp {
        h = mix_word(h, t.seq as u64);
    }
    h = mix_word(h, (info.total_len as u64) << 8 | (info.version as u64) << 3 | info.protocol as u64);
    // Final avalanche so the low bits (which the hash table uses for
    // bucketing) are as well distributed as the high bits.
    h ^= h >> 32;
    h = h.wrapping_mul(0xd6e8_feb8_6659_fd93);
    h ^ (h >> 32)
}

/// 128-bit packet fingerprint: two independent multiplicative hash chains
/// fed with 64-bit words (eight bytes per step instead of one). It is a
/// streaming hash: the value depends only on the bytes fed, not on how they
/// were split across [`Fingerprint::update`] calls.
#[derive(Clone)]
pub struct Fingerprint {
    a: [u64; 2],
    b: [u64; 2],
    buf: [u8; 16],
    buf_len: usize,
}

impl Default for Fingerprint {
    fn default() -> Self {
        Self::new()
    }
}

impl Fingerprint {
    pub fn new() -> Self {
        Self { a: [0xcbf2_9ce4_8422_2325, 0x9e37_79b9_7f4a_7c15], b: [0x8422_2325_cbf2_9ce4, 0xd6e8_feb8_6659_fd93], buf: [0; 16], buf_len: 0 }
    }

    /// Absorb a 16-byte block: four independent chains, so the per-word
    /// multiply latency overlaps instead of serialising.
    #[inline]
    fn absorb_block(&mut self, lo: u64, hi: u64) {
        self.a[0] = (self.a[0] ^ lo).wrapping_mul(0x100_0000_01b3);
        self.a[1] = (self.a[1] ^ hi.rotate_left(31)).wrapping_mul(0x100_0000_01b3);
        self.b[0] = (self.b[0] ^ lo.rotate_left(17) ^ 0x9e).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        self.b[1] = (self.b[1] ^ hi ^ 0x5a).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        // Complete a partially filled block from the previous call first.
        if self.buf_len != 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let (lo, hi) = block_words(&self.buf);
                self.absorb_block(lo, hi);
                self.buf = [0; 16];
                self.buf_len = 0;
            } else {
                return;
            }
        }
        let mut blocks = data.chunks_exact(16);
        for c in &mut blocks {
            let (lo, hi) = block_words(c);
            self.absorb_block(lo, hi);
        }
        let rest = blocks.remainder();
        if !rest.is_empty() {
            self.buf[..rest.len()].copy_from_slice(rest);
            self.buf_len = rest.len();
        }
    }

    /// Fold a pending partial block into the state. Its length is mixed in so
    /// that inputs differing only in trailing zero bytes cannot collide.
    #[inline]
    fn flush_pending(&mut self) {
        if self.buf_len != 0 {
            let (mut lo, mut hi) = block_words(&self.buf);
            let tag = (self.buf_len as u64) << 56;
            lo ^= tag;
            hi ^= tag.rotate_left(32);
            self.absorb_block(lo, hi);
            self.buf = [0; 16];
            self.buf_len = 0;
        }
    }

    pub fn finish(&mut self) -> u128 {
        self.flush_pending();
        let mut a = self.a[0] ^ self.a[1].rotate_left(29);
        let mut b = self.b[0] ^ self.b[1].rotate_left(41);
        // Final avalanche so related inputs do not produce related outputs.
        a ^= a >> 31;
        a = a.wrapping_mul(0x736a_5c9b_4ea5_f1a3);
        a ^= a >> 32;
        b ^= b >> 29;
        b = b.wrapping_mul(0x6c92_2467_2b9a_5cd1);
        b ^= b >> 32;
        ((a as u128) << 64) | b as u128
    }
}

#[inline]
fn block_words(block: &[u8]) -> (u64, u64) {
    let lo = u64::from_ne_bytes(block[..8].try_into().unwrap());
    let hi = u64::from_ne_bytes(block[8..].try_into().unwrap());
    (lo, hi)
}

/// Return a copy of `raw` whose IPv4 header and TCP/UDP checksums are all
/// valid. Captured outbound packets may carry offloaded (invalid) checksums,
/// so packets held back and reinjected later must be normalised first.
pub fn normalize_packet(raw: &[u8]) -> Option<Vec<u8>> {
    let info = parse_packet(raw).ok()?;
    let mut out = raw[..info.total_len].to_vec();
    if info.version == 4 {
        let hdr_len = info.l4_offset;
        out[10] = 0;
        out[11] = 0;
        let c = checksum(&out[..hdr_len]);
        out[10..12].copy_from_slice(&c.to_be_bytes());
    }
    let l4_start = info.l4_offset;
    if info.protocol == IPPROTO_TCP {
        let cks_off = l4_start + 16;
        if cks_off + 2 > out.len() {
            return None;
        }
        out[cks_off] = 0;
        out[cks_off + 1] = 0;
        let c = l4_checksum(info.src, info.dst, IPPROTO_TCP, &out[l4_start..]);
        out[cks_off..cks_off + 2].copy_from_slice(&c.to_be_bytes());
    } else if info.protocol == IPPROTO_UDP {
        let cks_off = l4_start + 6;
        if cks_off + 2 > out.len() {
            return None;
        }
        let old = [out[cks_off], out[cks_off + 1]];
        out[cks_off] = 0;
        out[cks_off + 1] = 0;
        let mut c = l4_checksum(info.src, info.dst, IPPROTO_UDP, &out[l4_start..]);
        if c == 0 {
            if info.version == 4 && old == [0, 0] {
                // IPv4 UDP checksum 0 means "none"; keep it that way.
                c = 0;
            } else {
                c = 0xffff;
            }
        }
        out[cks_off..cks_off + 2].copy_from_slice(&c.to_be_bytes());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_rfc1071_vector() {
        // Classic IPv4 header example: checksum 0xb861 for the header below.
        let mut hdr = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x00,
            0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        ipv4_header_checksum(&mut hdr);
        assert_eq!(u16::from_be_bytes([hdr[10], hdr[11]]), 0xb861);
    }

    #[test]
    fn parse_rejects_garbage() {
        assert!(parse_packet(&[]).is_err());
        assert!(parse_packet(&[0x45]).is_err());
        assert!(parse_packet(&[0x00; 60]).is_err());
        assert!(parse_packet(&[0xff; 40]).is_err());
    }

    /// Minimal IPv4 + TCP packet with a 4-byte payload.
    fn sample_v4_tcp(seq: u32, payload: &[u8]) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = IPPROTO_TCP;
        p[12..16].copy_from_slice(&[10, 0, 0, 2]);
        p[16..20].copy_from_slice(&[93, 184, 215, 14]);
        p[20..22].copy_from_slice(&40000u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[32] = 0x50;
        p[33] = TCP_ACK | TCP_PSH;
        p[34..36].copy_from_slice(&64240u16.to_be_bytes());
        p[36..38].copy_from_slice(&[0xaa, 0xbb]); // arbitrary checksum bytes
        p[40..].copy_from_slice(payload);
        p
    }

    /// Reference implementation: hash the whole packet with the two checksum
    /// fields replaced by zeros, then hash the length. The streaming
    /// `canonical_fingerprint_with_info` must produce exactly this value.
    fn reference_canonical(raw: &[u8], info: &PacketInfo) -> u128 {
        let mut copy = raw[..info.total_len.min(raw.len())].to_vec();
        if copy.len() >= 12 {
            copy[10] = 0;
            copy[11] = 0;
        }
        if copy.len() >= 38 {
            copy[20 + 16] = 0; // l4_offset = 20; TCP checksum at +16
            copy[20 + 17] = 0;
        }
        let mut h = Fingerprint::new();
        h.update(&copy);
        h.update(&(copy.len() as u32).to_be_bytes());
        h.finish()
    }

    #[test]
    fn canonical_fingerprint_matches_reference_and_ignores_checksums() {
        let pkt = sample_v4_tcp(1234, b"abcd");
        let info = parse_packet(&pkt).unwrap();
        let fp = canonical_fingerprint(&pkt).unwrap();
        assert_eq!(fp, canonical_fingerprint_with_info(&pkt, &info));
        assert_eq!(fp, reference_canonical(&pkt, &info));
        // Changing checksum fields (as the driver may do) must not change it.
        let mut other = pkt.clone();
        other[10] = 0x12;
        other[11] = 0x34;
        other[36] = 0x56;
        other[37] = 0x78;
        let info2 = parse_packet(&other).unwrap();
        assert_eq!(fp, canonical_fingerprint_with_info(&other, &info2));
        // Changing the payload must change it.
        let mut changed = pkt.clone();
        *changed.last_mut().unwrap() ^= 1;
        let info3 = parse_packet(&changed).unwrap();
        assert_ne!(fp, canonical_fingerprint_with_info(&changed, &info3));
    }

    #[test]
    fn l4_checksum_matches_pseudo_header_reference() {
        let pkt = sample_v4_tcp(77, b"hello");
        let info = parse_packet(&pkt).unwrap();
        let mut seg = pkt[20..].to_vec();
        seg[16] = 0;
        seg[17] = 0;
        // Reference: materialise pseudo-header (src, dst, zero, proto, len).
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&[10, 0, 0, 2]);
        pseudo.extend_from_slice(&[93, 184, 215, 14]);
        pseudo.extend_from_slice(&[0, IPPROTO_TCP]);
        pseudo.extend_from_slice(&(seg.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(&seg);
        let expected = checksum(&pseudo);
        assert_eq!(l4_checksum(info.src, info.dst, IPPROTO_TCP, &seg), expected);
    }

    #[test]
    fn location_key_ignores_payload_and_checksums_but_not_seq() {
        let a = sample_v4_tcp(500, b"aaaa");
        let b_ = sample_v4_tcp(500, b"bbbb");
        let c = sample_v4_tcp(501, b"aaaa");
        let ia = parse_packet(&a).unwrap();
        let ib = parse_packet(&b_).unwrap();
        let ic = parse_packet(&c).unwrap();
        assert_eq!(packet_location_key(&ia), packet_location_key(&ib));
        assert_ne!(packet_location_key(&ia), packet_location_key(&ic));
    }
}

