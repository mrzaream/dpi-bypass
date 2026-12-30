//! Packet construction helpers for the simulator and tests.

use std::net::{IpAddr, Ipv4Addr};

use dpi_core::packet::{self, IPPROTO_TCP, IPPROTO_UDP, TCP_ACK};

#[allow(clippy::too_many_arguments)]
pub fn ipv4_tcp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let tcp_len = 20 + payload.len();
    let total = 20 + tcp_len;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IPPROTO_TCP;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let hc = packet::checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hc.to_be_bytes());
    {
        let t = &mut pkt[20..];
        t[0..2].copy_from_slice(&sport.to_be_bytes());
        t[2..4].copy_from_slice(&dport.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[8..12].copy_from_slice(&ack.to_be_bytes());
        t[12] = 0x50; // data offset 5
        t[13] = flags;
        t[14..16].copy_from_slice(&65535u16.to_be_bytes());
        t[20..].copy_from_slice(payload);
    }
    let cks = packet::l4_checksum(IpAddr::V4(src), IpAddr::V4(dst), IPPROTO_TCP, &pkt[20..]);
    pkt[36..38].copy_from_slice(&cks.to_be_bytes());
    pkt
}

pub fn ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total = 20 + udp_len;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IPPROTO_UDP;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let hc = packet::checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hc.to_be_bytes());
    {
        let u = &mut pkt[20..];
        u[0..2].copy_from_slice(&sport.to_be_bytes());
        u[2..4].copy_from_slice(&dport.to_be_bytes());
        u[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        u[8..].copy_from_slice(payload);
    }
    let cks = packet::l4_checksum(IpAddr::V4(src), IpAddr::V4(dst), IPPROTO_UDP, &pkt[20..]);
    let cks = if cks == 0 { 0xffff } else { cks };
    pkt[26..28].copy_from_slice(&cks.to_be_bytes());
    pkt
}

/// Build a packet FROM the server TO the client: swaps addresses and ports of
/// the client->server packet `client_raw`.
pub fn build_server_packet(client_raw: &[u8], seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Option<Vec<u8>> {
    let info = packet::parse_packet(client_raw).ok()?;
    let tcp = info.tcp?;
    let ip_hdr_len = info.l4_offset;
    let tcp_hdr_len = 20usize;
    let l4_len = tcp_hdr_len + payload.len();
    let ext_len = ip_hdr_len - if info.version == 6 { 40 } else { 0 };
    let mut out = Vec::with_capacity(ip_hdr_len + l4_len);
    out.extend_from_slice(&client_raw[..ip_hdr_len]);
    match (info.version, info.src, info.dst) {
        (4, IpAddr::V4(c), IpAddr::V4(s)) => {
            out[12..16].copy_from_slice(&s.octets());
            out[16..20].copy_from_slice(&c.octets());
            let total = (ip_hdr_len + l4_len) as u16;
            out[2..4].copy_from_slice(&total.to_be_bytes());
            out[10] = 0;
            out[11] = 0;
            let hc = packet::checksum(&out[..ip_hdr_len]);
            out[10..12].copy_from_slice(&hc.to_be_bytes());
        }
        (6, IpAddr::V6(c), IpAddr::V6(s)) => {
            out[8..24].copy_from_slice(&s.octets());
            out[24..40].copy_from_slice(&c.octets());
            let plen = (ext_len + l4_len) as u16;
            out[4..6].copy_from_slice(&plen.to_be_bytes());
        }
        _ => return None,
    }
    let mut hdr = [0u8; 20];
    hdr[0..2].copy_from_slice(&info.dst_port.to_be_bytes());
    hdr[2..4].copy_from_slice(&info.src_port.to_be_bytes());
    hdr[4..8].copy_from_slice(&seq.to_be_bytes());
    hdr[8..12].copy_from_slice(&ack.to_be_bytes());
    hdr[12] = 0x50;
    hdr[13] = flags;
    hdr[14..16].copy_from_slice(&65535u16.to_be_bytes());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    let seg_start = out.len() - l4_len;
    let cks = packet::l4_checksum(info.dst, info.src, IPPROTO_TCP, &out[seg_start..]);
    out[seg_start + 16..seg_start + 18].copy_from_slice(&cks.to_be_bytes());
    let _ = tcp;
    Some(out)
}

/// RST towards the client, as if sent by the server.
pub fn inject_client_reset(client_raw: &[u8]) -> Option<Vec<u8>> {
    let info = packet::parse_packet(client_raw).ok()?;
    let tcp = info.tcp?;
    let syn = tcp.flags & packet::TCP_SYN != 0;
    let seq = if syn { 0 } else { tcp.seq.wrapping_add(info.payload_len() as u32) };
    let ack = if syn { tcp.seq.wrapping_add(1) } else { tcp.seq };
    build_server_packet(client_raw, seq, ack, packet::TCP_RST | TCP_ACK, &[])
}

/// A pure ACK from the server.
pub fn server_ack(client_raw: &[u8], snd: u32, rcv: u32) -> Option<Vec<u8>> {
    build_server_packet(client_raw, snd, rcv, TCP_ACK, &[])
}

/// An HTTP request for a host.
pub fn http_request(host: &str) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n").into_bytes()
}

/// A DNS wire query.
pub fn dns_query(domain: &str, qtype: u16) -> Vec<u8> {
    dpi_core::dns::build_query(domain, qtype, 0x4242).expect("valid domain")
}

/// Whether the packet passes WinDivert-style checksum validation.
pub fn packet_checksums_valid(raw: &[u8]) -> bool {
    let Ok(info) = packet::parse_packet(raw) else {
        return false;
    };
    if info.version == 4 {
        let mut hdr = raw[..info.l4_offset].to_vec();
        let stored = u16::from_be_bytes([hdr[10], hdr[11]]);
        hdr[10] = 0;
        hdr[11] = 0;
        let c = packet::checksum(&hdr);
        if stored != 0 && c != stored {
            return false;
        }
    }
    let l4 = &raw[info.l4_offset..info.total_len];
    if info.protocol == IPPROTO_TCP {
        let stored = u16::from_be_bytes([l4[16], l4[17]]);
        let mut seg = l4.to_vec();
        seg[16] = 0;
        seg[17] = 0;
        let calc = packet::l4_checksum(info.src, info.dst, IPPROTO_TCP, &seg);
        stored == calc
    } else {
        let stored = u16::from_be_bytes([l4[6], l4[7]]);
        if stored == 0 && info.version == 4 {
            return true;
        }
        let mut seg = l4.to_vec();
        seg[6] = 0;
        seg[7] = 0;
        let calc = packet::l4_checksum(info.src, info.dst, IPPROTO_UDP, &seg);
        let calc = if calc == 0 { 0xffff } else { calc };
        stored == calc
    }
}

// ---------------------------------------------------------------------------
// Tiny TCP server endpoint with a receive buffer (handles out-of-order data)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct TcpServer {
    pub isn: u32,
    /// Next expected client sequence number.
    pub rcv_nxt: u32,
    /// Next server sequence number.
    pub snd_nxt: u32,
    /// Contiguous client payload received so far.
    pub received: Vec<u8>,
    /// Out-of-order / not-yet-contiguous segments: absolute seq -> payload.
    pending: Vec<(u32, Vec<u8>)>,
    pub closed: bool,
    pub window: u32,
    pub invalid_checksum_drops: u64,
    pub expired_ttl_drops: u64,
    pub out_of_window_drops: u64,
    /// Minimum TTL a packet needs to still reach the server (models hop limit).
    pub min_ttl: u8,
}

impl TcpServer {
    pub fn new(isn: u32) -> Self {
        Self {
            isn,
            rcv_nxt: 0,
            snd_nxt: isn,
            received: Vec::new(),
            pending: Vec::new(),
            closed: false,
            window: 65535,
            invalid_checksum_drops: 0,
            expired_ttl_drops: 0,
            out_of_window_drops: 0,
            min_ttl: 8,
        }
    }

    pub fn pending_len(&self) -> (usize, usize) {
        (self.pending.len(), self.pending.iter().map(|(_, d)| d.len()).sum())
    }

    fn drain(&mut self) {
        loop {
            let mut progressed = false;
            let mut best: Option<usize> = None;
            for (i, (start, data)) in self.pending.iter().enumerate() {
                let end = start.wrapping_add(data.len() as u32);
                let d = self.rcv_nxt.wrapping_sub(*start) as i32;
                if d >= 0 && (self.rcv_nxt.wrapping_sub(end) as i32) < 0 {
                    // segment covers rcv_nxt (possibly starting before it)
                    if best.map_or(true, |b| self.pending[b].0 < *start) {
                        best = Some(i);
                    }
                }
            }
            if let Some(i) = best {
                let (start, data) = self.pending.swap_remove(i);
                let skip = self.rcv_nxt.wrapping_sub(start) as usize;
                if skip < data.len() {
                    self.received.extend_from_slice(&data[skip..]);
                    self.rcv_nxt = self.rcv_nxt.wrapping_add((data.len() - skip) as u32);
                }
                progressed = true;
            }
            if !progressed {
                break;
            }
        }
    }

    /// Process a client segment that reaches the server. Returns the packets
    /// the server sends back.
    pub fn on_segment(&mut self, raw: &[u8]) -> Vec<Vec<u8>> {
        let Ok(info) = packet::parse_packet(raw) else {
            return Vec::new();
        };
        let Some(tcp) = info.tcp else { return Vec::new() };
        if info.ttl < self.min_ttl {
            // Hop limit expired somewhere between the DPI and the server.
            self.expired_ttl_drops += 1;
            return Vec::new();
        }
        if tcp.flags & packet::TCP_RST != 0 {
            self.closed = true;
            return Vec::new();
        }
        if !packet_checksums_valid(raw) {
            // Real NICs/routers drop packets with an invalid TCP checksum.
            self.invalid_checksum_drops += 1;
            return Vec::new();
        }
        let payload = info.payload(raw);
        let mut replies: Vec<Vec<u8>> = Vec::new();
        if tcp.flags & packet::TCP_SYN != 0 {
            self.rcv_nxt = tcp.seq.wrapping_add(1);
            self.snd_nxt = self.isn.wrapping_add(1);
            if let Some(pkt) = build_server_packet(raw, self.snd_nxt, self.rcv_nxt, packet::TCP_SYN | TCP_ACK, &[]) {
                replies.push(pkt);
            }
            return replies;
        }
        if payload.is_empty() {
            if tcp.flags & packet::TCP_FIN != 0 {
                self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                self.closed = true;
                if let Some(pkt) = build_server_packet(raw, self.snd_nxt, self.rcv_nxt, packet::TCP_FIN | TCP_ACK, &[]) {
                    replies.push(pkt);
                }
            }
            return replies;
        }
        // Window check: accept anything within [rcv_nxt - window, rcv_nxt + window].
        let diff = tcp.seq.wrapping_sub(self.rcv_nxt) as i32;
        if diff > self.window as i32 || diff < -1_000_000 {
            self.out_of_window_drops += 1;
            if let Some(ack) = build_server_packet(raw, self.snd_nxt, self.rcv_nxt, packet::TCP_ACK, &[]) {
                replies.push(ack);
            }
            return replies;
        }
        let abs_end = tcp.seq.wrapping_add(payload.len() as u32);
        if (abs_end.wrapping_sub(self.rcv_nxt) as i32) > 0 {
            // Segment has new data. First-wins on exact duplicate start.
            if !self.pending.iter().any(|(s, _)| *s == tcp.seq) {
                self.pending.push((tcp.seq, payload.to_vec()));
            }
            self.drain();
        }
        if let Some(ack) = build_server_packet(raw, self.snd_nxt, self.rcv_nxt, packet::TCP_ACK, &[]) {
            replies.push(ack);
        }
        if tcp.flags & packet::TCP_FIN != 0 {
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.closed = true;
            if let Some(pkt) = build_server_packet(raw, self.snd_nxt, self.rcv_nxt, packet::TCP_FIN | packet::TCP_ACK, &[]) {
                replies.push(pkt);
            }
        }
        replies
    }
}

/// IPv6 TCP segment builder.
#[allow(clippy::too_many_arguments)]
pub fn ipv6_tcp(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let tcp_len = 20 + payload.len();
    let mut pkt = vec![0u8; 40 + tcp_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
    pkt[6] = IPPROTO_TCP;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    {
        let t = &mut pkt[40..];
        t[0..2].copy_from_slice(&sport.to_be_bytes());
        t[2..4].copy_from_slice(&dport.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[8..12].copy_from_slice(&ack.to_be_bytes());
        t[12] = 0x50;
        t[13] = flags;
        t[14..16].copy_from_slice(&65535u16.to_be_bytes());
        t[20..].copy_from_slice(payload);
    }
    let cks = packet::l4_checksum(IpAddr::V6(src), IpAddr::V6(dst), IPPROTO_TCP, &pkt[40..]);
    pkt[56..58].copy_from_slice(&cks.to_be_bytes());
    pkt
}
