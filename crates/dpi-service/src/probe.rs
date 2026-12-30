//! Network probes used by diagnostics and auto-tune. Platform-independent
//! (std::net only). The runner wires them to the engine: probes tagged
//! `direct` run with the engine suspended (raw path), probes tagged `bypass`
//! run while the engine applies the candidate strategy to the domain.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use dpi_core::diagnostics::{
    classify, DnsCheck, Diagnosis, ProbeReport, ProbeSet, TcpOutcome, TlsOutcome,
};
use dpi_core::{dns, tls};

/// Resolve a hostname via the OS resolver. Returns all addresses (may be
/// empty for NXDOMAIN). Uses port 443 to get the A/AAAA set.
pub fn resolve_system(domain: &str, timeout: Duration) -> Result<Vec<IpAddr>, String> {
    // `to_socket_addrs` has no timeout of its own, so it runs on a helper
    // thread that is left to finish on its own if the caller gives up.
    let host = format!("{domain}:443");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res = host.to_socket_addrs().map(|it| {
            let mut v: Vec<IpAddr> = it.map(|s| s.ip()).collect();
            v.sort_unstable();
            v.dedup();
            v
        });
        let _ = tx.send(res);
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(ips)) => Ok(ips),
        Ok(Err(e)) => Err(format!("system resolver: {e}")),
        Err(_) => Err("system resolver timed out".into()),
    }
}

/// Callback that performs one DoH exchange for a wire-format query.
pub type DohPost<'a> = &'a dyn Fn(&[u8]) -> Result<Vec<u8>, String>;

/// Run a DNS query through the given DoH transport (blocking).
pub fn resolve_doh(domain: &str, qtype: u16, post: DohPost<'_>) -> Result<Vec<IpAddr>, String> {
    let q = dns::build_query(domain, qtype, 0x1234).map_err(|e| format!("bad domain: {e:?}"))?;
    let wire = post(&q)?;
    let resp = dns::parse_response(&wire).map_err(|e| format!("DoH response parse: {e:?}"))?;
    if resp.rcode != 0 {
        return Err(format!("DoH rcode {}", resp.rcode));
    }
    Ok(resp.ips)
}

pub fn dns_check(domain: &str, post: DohPost<'_>) -> DnsCheck {
    let mut chk = DnsCheck::default();
    match resolve_system(domain, Duration::from_secs(4)) {
        Ok(ips) => chk.system_ips = ips,
        Err(e) => chk.system_error = Some(e),
    }
    let want_aaaa = chk.system_ips.iter().any(|ip| ip.is_ipv6()) && !chk.system_ips.iter().any(|ip| ip.is_ipv4());
    let qtype = if want_aaaa { dns::TYPE_AAAA } else { dns::TYPE_A };
    match resolve_doh(domain, qtype, post) {
        Ok(ips) => chk.doh_ips = ips,
        Err(e) => chk.doh_error = Some(e),
    }
    chk
}

fn os_error_outcome(e: &std::io::Error, kind_fallback: TcpOutcome) -> TcpOutcome {
    match e.kind() {
        ErrorKind::ConnectionRefused => TcpOutcome::Refused,
        ErrorKind::ConnectionReset | ErrorKind::BrokenPipe => TcpOutcome::Reset,
        ErrorKind::TimedOut | ErrorKind::WouldBlock => TcpOutcome::TimedOut,
        _ => match e.raw_os_error() {
            Some(10061) => TcpOutcome::Refused,
            Some(10054) | Some(104) => TcpOutcome::Reset,
            Some(10060) | Some(110) => TcpOutcome::TimedOut,
            _ => kind_fallback,
        },
    }
}

/// Is this a TLS ServerHello record (record type 22, handshake type 2)?
pub fn is_server_hello(buf: &[u8]) -> bool {
    buf.len() >= 9 && buf[0] == tls::TLS_RECORD_HANDSHAKE && buf[1] == 0x03 && buf[5] == 0x02
}

/// Direct TCP connect + TLS ClientHello probe to `ip:port`.
pub fn tcp_tls_probe(ip: IpAddr, domain: &str, port: u16, timeout: Duration) -> (TcpOutcome, TlsOutcome) {
    let addr = SocketAddr::new(ip, port);
    let t0 = Instant::now();
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => return (os_error_outcome(&e, TcpOutcome::Error(e.to_string())), TlsOutcome::Error("not connected".into())),
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let hello = tls::build_client_hello(domain, t0.elapsed().as_nanos() as u64 | 1);
    if let Err(e) = stream.write_all(&hello) {
        if e.kind() == ErrorKind::TimedOut {
            return (TcpOutcome::Connected, TlsOutcome::TimedOut);
        }
        return (TcpOutcome::Connected, TlsOutcome::Error(format!("write: {e}")));
    }
    let _ = stream.flush();

    // Read the first record: 5-byte header + body (bounded).
    let mut hdr = [0u8; 5];
    match read_exact_or_err(&mut stream, &mut hdr) {
        Ok(()) => {}
        Err(ReadFail::Eof) => return (TcpOutcome::Connected, TlsOutcome::Closed),
        Err(ReadFail::Reset) => return (TcpOutcome::Connected, TlsOutcome::Reset),
        Err(ReadFail::Timeout) => return (TcpOutcome::Connected, TlsOutcome::TimedOut),
        Err(ReadFail::Other(e)) => return (TcpOutcome::Connected, TlsOutcome::Error(e)),
    }
    let body_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if hdr[0] != tls::TLS_RECORD_HANDSHAKE {
        // e.g. an alert record (0x15): the peer answered but refused the handshake.
        return (TcpOutcome::Connected, TlsOutcome::Closed);
    }
    if body_len == 0 || body_len > 16_384 {
        return (TcpOutcome::Connected, TlsOutcome::Error("malformed TLS record length".into()));
    }
    let mut body = vec![0u8; (body_len + 5).min(256)];
    let want = body.len();
    match read_exact_or_err(&mut stream, &mut body[..want]) {
        Ok(()) => {}
        Err(ReadFail::Eof) => return (TcpOutcome::Connected, TlsOutcome::Closed),
        Err(ReadFail::Reset) => return (TcpOutcome::Connected, TlsOutcome::Reset),
        Err(ReadFail::Timeout) => return (TcpOutcome::Connected, TlsOutcome::TimedOut),
        Err(ReadFail::Other(e)) => return (TcpOutcome::Connected, TlsOutcome::Error(e)),
    }
    let mut first = hdr.to_vec();
    first.extend_from_slice(&body[..(want - 5).min(4)]);
    if is_server_hello(&first) {
        (TcpOutcome::Connected, TlsOutcome::ServerHello)
    } else if body[0] == 0x15 || body[0] == 0x02 {
        // Alert record or another handshake message type.
        (TcpOutcome::Connected, TlsOutcome::Closed)
    } else {
        (TcpOutcome::Connected, TlsOutcome::Closed)
    }
}

enum ReadFail {
    Eof,
    Reset,
    Timeout,
    Other(String),
}

fn read_exact_or_err(stream: &mut TcpStream, buf: &mut [u8]) -> Result<(), ReadFail> {
    let mut got = 0;
    while got < buf.len() {
        match stream.read(&mut buf[got..]) {
            Ok(0) => return Err(ReadFail::Eof),
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(match os_error_outcome(&e, TcpOutcome::Error(e.to_string())) {
                    TcpOutcome::Reset => ReadFail::Reset,
                    TcpOutcome::TimedOut => ReadFail::Timeout,
                    _ => ReadFail::Other(e.to_string()),
                });
            }
        }
    }
    Ok(())
}

/// Build a QUIC version-negotiation probe datagram (long header with an
/// unsupported GREASE version). A QUIC server answers with a Version
/// Negotiation packet whose version field is 0.
pub fn quic_vn_probe(seed: u64) -> Vec<u8> {
    let mut p = Vec::with_capacity(64);
    p.push(0xc3); // long header (1), fixed bit (1), type 3 (0xc0 | 3 = "retry-like"; servers answer VN for any long header with unknown version)
    p.extend_from_slice(&0x1a2a_3a4au32.to_be_bytes()); // unsupported version
    p.push(8);
    for i in 0..8u8 {
        p.push((seed as u8).wrapping_add(i.wrapping_mul(7)));
    }
    p.push(8);
    for i in 0..8u8 {
        p.push((seed >> 8) as u8 ^ i.wrapping_mul(13));
    }
    // Total datagram length must be at least 1200 bytes for some servers.
    p.resize(1200, 0);
    p
}

/// Returns true if `reply` looks like a QUIC Version Negotiation packet
/// (version field == 0).
pub fn is_quic_version_negotiation(reply: &[u8]) -> bool {
    reply.len() >= 7 && (reply[0] & 0x80) != 0 && reply[1..5] == [0, 0, 0, 0]
}

/// UDP/443 QUIC reachability probe.
pub fn quic_probe(ip: IpAddr, timeout: Duration) -> Option<bool> {
    let local: SocketAddr = if ip.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let sock = UdpSocket::bind(local).ok()?;
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let dst = SocketAddr::new(ip, 443);
    sock.send_to(&quic_vn_probe(0x55aa), dst).ok()?;
    let mut buf = [0u8; 1500];
    match sock.recv_from(&mut buf) {
        Ok((n, from)) if from.ip() == ip => Some(is_quic_version_negotiation(&buf[..n]) || (buf[0] & 0x80) != 0),
        _ => Some(false),
    }
}

/// Full probe set for one IP.
pub fn probe_set(ips: &[IpAddr], domain: &str, timeout: Duration) -> ProbeSet {
    let ip = ips.iter().find(|ip| ip.is_ipv4()).or_else(|| ips.first()).copied();
    let Some(ip) = ip else {
        return ProbeSet { tcp: None, tls: None, quic_responded: None };
    };
    let (tcp, tls) = tcp_tls_probe(ip, domain, 443, timeout);
    let quic = quic_probe(ip, timeout);
    ProbeSet { tcp: Some(tcp), tls: Some(tls), quic_responded: quic }
}

/// Evaluate a domain for diagnostics.
///
/// `direct` runs with bypass not engaged; `with_bypass` runs with the active
/// strategy applied to the domain (or None when the engine is not running).
pub fn diagnose_domain(
    domain: &str,
    post: DohPost<'_>,
    direct: &dyn Fn(&str, &[IpAddr]) -> ProbeSet,
    with_bypass: &dyn Fn(&str, &[IpAddr]) -> ProbeSet,
    bypass_engaged: bool,
) -> Diagnosis {
    let dns = dns_check(domain, post);
    let target_ips: Vec<IpAddr> = if !dns.system_ips.is_empty() { dns.system_ips.clone() } else { dns.doh_ips.clone() };
    let direct_set = if target_ips.is_empty() { ProbeSet::default() } else { direct(domain, &target_ips) };
    let bypass_set = if bypass_engaged && !target_ips.is_empty() {
        with_bypass(domain, &target_ips)
    } else {
        ProbeSet::default()
    };
    let report = ProbeReport {
        domain: domain.to_string(),
        dns,
        direct: direct_set,
        with_bypass: bypass_set,
        bypass_engaged,
        // The caller applies the strategy through its own engine handle; the
        // name is only known to the control plane, which fills it in itself.
        active_profile: None,
    };
    classify(&report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_hello_detection() {
        let mut r = vec![0x16, 0x03, 0x03, 0x00, 0x40, 0x02, 0x00, 0x00, 0x3c];
        r.extend_from_slice(&[0u8; 60]);
        assert!(is_server_hello(&r));
        let mut a = r.clone();
        a[5] = 0x01;
        assert!(!is_server_hello(&a));
        assert!(!is_server_hello(&[0x16, 0x03]));
    }

    #[test]
    fn quic_vn_packet_detection() {
        let mut vn = vec![0x80u8, 0, 0, 0, 0, 8];
        vn.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(is_quic_version_negotiation(&vn));
        assert!(!is_quic_version_negotiation(&[0x40, 0, 0, 0, 1]));
        let probe = quic_vn_probe(7);
        assert_eq!(probe.len(), 1200);
        assert_eq!(probe[0] & 0x80, 0x80);
    }

    #[test]
    fn system_resolver_handles_localhost() {
        let ips = resolve_system("localhost", Duration::from_secs(3)).unwrap();
        assert!(!ips.is_empty());
    }

    #[test]
    fn refused_port_is_classified() {
        // Bind an ephemeral port, read its number and close it so connecting is refused.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let (tcp, _tls) = tcp_tls_probe(IpAddr::from([127, 0, 0, 1]), "example.org", port, Duration::from_secs(2));
        // On Windows (and on the GitHub-hosted Windows runners in particular)
        // the firewall may silently drop the SYN to a closed loopback port, so
        // the OS reports a timeout instead of a refusal. Both mean "nothing is
        // listening"; Unix always reports a refusal or reset here.
        #[cfg(not(windows))]
        assert!(matches!(tcp, TcpOutcome::Refused | TcpOutcome::Reset), "got {tcp:?}");
        #[cfg(windows)]
        assert!(
            matches!(tcp, TcpOutcome::Refused | TcpOutcome::Reset | TcpOutcome::TimedOut),
            "got {tcp:?}"
        );
    }
}
