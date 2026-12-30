//! Pure classification logic that turns probe results into a diagnosis.
//!
//! The service performs the actual measurements (DNS queries, TCP connects,
//! TLS ClientHello probes, QUIC version-negotiation probes) and fills a
//! `ProbeReport`; this module decides what it means and — importantly — says
//! clearly when local packet manipulation cannot help.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::dns::is_suspicious_ip;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DnsCheck {
    pub system_ips: Vec<IpAddr>,
    pub doh_ips: Vec<IpAddr>,
    pub system_error: Option<String>,
    pub doh_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TcpOutcome {
    Connected,
    Refused,
    Reset,
    TimedOut,
    Error(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TlsOutcome {
    /// A valid ServerHello was received (handshake progressed past SNI inspection).
    ServerHello,
    Reset,
    TimedOut,
    /// Connection closed without a ServerHello.
    Closed,
    Error(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProbeSet {
    pub tcp: Option<TcpOutcome>,
    pub tls: Option<TlsOutcome>,
    /// Some(true): server answered a QUIC version-negotiation probe.
    pub quic_responded: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeReport {
    pub domain: String,
    pub dns: DnsCheck,
    /// Probes sent with the engine passing this domain through untouched.
    pub direct: ProbeSet,
    /// Probes sent while the active strategy was applied to this domain.
    pub with_bypass: ProbeSet,
    /// True if the engine was running and the strategy was actually applied.
    pub bypass_engaged: bool,
    /// Name of the strategy that was applied for the `with_bypass` probes.
    #[serde(default)]
    pub active_profile: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Finding {
    DnsTampering { detail: String },
    SniFiltering { detail: String },
    ConnectionReset { detail: String },
    QuicBlocking { detail: String },
    IpBlocking { detail: String },
    BypassEffective { detail: String },
    BypassIneffective { detail: String },
    NoFilteringDetected { detail: String },
    Inconclusive { detail: String },
}

impl Finding {
    pub fn title(&self) -> &'static str {
        match self {
            Finding::DnsTampering { .. } => "DNS tampering / poisoning",
            Finding::SniFiltering { .. } => "SNI filtering",
            Finding::ConnectionReset { .. } => "Connection reset",
            Finding::QuicBlocking { .. } => "QUIC (UDP 443) blocked",
            Finding::IpBlocking { .. } => "IP-level blocking",
            Finding::BypassEffective { .. } => "Filtering bypassed by active profile",
            Finding::BypassIneffective { .. } => "Active profile did not bypass the filter",
            Finding::NoFilteringDetected { .. } => "No filtering detected",
            Finding::Inconclusive { .. } => "Inconclusive",
        }
    }
    pub fn detail(&self) -> &str {
        match self {
            Finding::DnsTampering { detail }
            | Finding::SniFiltering { detail }
            | Finding::ConnectionReset { detail }
            | Finding::QuicBlocking { detail }
            | Finding::IpBlocking { detail }
            | Finding::BypassEffective { detail }
            | Finding::BypassIneffective { detail }
            | Finding::NoFilteringDetected { detail }
            | Finding::Inconclusive { detail } => detail,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Diagnosis {
    pub domain: String,
    pub primary: Finding,
    /// All findings, most important first (primary is findings[0]).
    pub findings: Vec<Finding>,
    /// Whether local packet manipulation (this tool) has a plausible way to help.
    pub can_local_help: bool,
    pub summary: String,
    pub recommendation: String,
}

fn tcp_connected(outcome: &Option<TcpOutcome>) -> Option<bool> {
    outcome.as_ref().map(|o| matches!(o, TcpOutcome::Connected))
}

fn tls_ok(set: &ProbeSet) -> bool {
    matches!(set.tls, Some(TlsOutcome::ServerHello))
}

fn dns_analysis(dns: &DnsCheck) -> Option<Finding> {
    let doh_good: Vec<IpAddr> = dns.doh_ips.iter().copied().filter(|ip| !is_suspicious_ip(*ip)).collect();
    let sys_good: Vec<IpAddr> = dns.system_ips.iter().copied().filter(|ip| !is_suspicious_ip(*ip)).collect();
    if doh_good.is_empty() {
        // Without a trustworthy reference we cannot tell; only flag obviously
        // bogus system answers.
        if !dns.system_ips.is_empty() && sys_good.is_empty() {
            return Some(Finding::DnsTampering {
                detail: format!(
                    "System resolver returned only suspicious addresses ({}); DoH reference unavailable.",
                    fmt_ips(&dns.system_ips)
                ),
            });
        }
        return None;
    }
    let system_failed = dns.system_ips.is_empty() || dns.system_error.is_some();
    if system_failed || sys_good.is_empty() {
        return Some(Finding::DnsTampering {
            detail: format!(
                "System resolver returned {} while DoH returned {}. This pattern indicates DNS tampering/poisoning.",
                if let Some(e) = &dns.system_error { format!("an error ({e})") } else { fmt_ips(&dns.system_ips) },
                fmt_ips(&doh_good)
            ),
        });
    }
    let overlap = sys_good.iter().any(|ip| doh_good.contains(ip));
    if !overlap {
        return Some(Finding::DnsTampering {
            detail: format!(
                "System resolver returned {} but DoH returned {} (no overlap). Answers may be poisoned or geo-redirected; verify with DoH enabled.",
                fmt_ips(&sys_good),
                fmt_ips(&doh_good)
            ),
        });
    }
    None
    }

fn fmt_ips(ips: &[IpAddr]) -> String {
    if ips.is_empty() {
        return "no addresses".into();
    }
    ips.iter().take(4).map(|i| i.to_string()).collect::<Vec<_>>().join(", ")
}

fn classify_tls_failure(domain: &str, direct: &ProbeSet) -> Option<Finding> {
    if tcp_connected(&direct.tcp) != Some(true) {
        return None;
    }
    match &direct.tls {
        Some(TlsOutcome::ServerHello) => None,
        Some(TlsOutcome::Reset) => Some(Finding::SniFiltering {
            detail: format!(
                "TCP connected to {domain}:443, but the connection was reset right after the TLS ClientHello (SNI). This is the typical signature of SNI-based filtering."
            ),
        }),
        Some(TlsOutcome::TimedOut) => Some(Finding::SniFiltering {
            detail: format!(
                "TCP connected to {domain}:443, but no ServerHello arrived after the ClientHello. This usually means the ClientHello was silently dropped because of its SNI, though a server-side block is also possible."
            ),
        }),
        Some(TlsOutcome::Closed) => Some(Finding::SniFiltering {
            detail: "The server closed the connection after the ClientHello without responding.".to_string(),
        }),
        Some(TlsOutcome::Error(e)) => Some(Finding::Inconclusive { detail: format!("TLS probe failed with a local error: {e}") }),
        None => None,
    }
}

pub fn classify(report: &ProbeReport) -> Diagnosis {
    let domain = report.domain.clone();
    let mut findings: Vec<Finding> = Vec::new();
    let direct = &report.direct;
    let can_help: bool;
    let recommendation: String;

    let dns_finding = dns_analysis(&report.dns);
    if let Some(f) = &dns_finding {
        findings.push(f.clone());
    }

    let direct_tls_failure = classify_tls_failure(&domain, direct);
    let direct_tcp = &direct.tcp;
    let direct_ip_timeout = matches!(direct_tcp, Some(TcpOutcome::TimedOut));
    let direct_tcp_refused = matches!(direct_tcp, Some(TcpOutcome::Refused));
    let direct_tcp_reset = matches!(direct_tcp, Some(TcpOutcome::Reset));

    // IP / transport level problems probed directly.
    if direct_ip_timeout {
        findings.push(Finding::IpBlocking {
            detail: format!(
                "TCP connection to {domain}:443 timed out (SYN got no response). This points to IP-level blocking or a blackholed address; local packet tricks cannot create reachability here."
            ),
        });
    } else if direct_tcp_reset {
        findings.push(Finding::ConnectionReset {
            detail: format!(
                "The TCP handshake to {domain}:443 was answered with RST. This is IP/port-level resetting, not SNI inspection, so local ClientHello splitting will not help."
            ),
        });
    } else if direct_tcp_refused {
        findings.push(Finding::ConnectionReset {
            detail: format!("{domain}:443 refused the connection (RST). The server or an on-path device is actively rejecting this IP."),
        });
    }
    if let Some(f) = &direct_tls_failure {
        if !matches!(f, Finding::Inconclusive { .. }) {
            findings.push(f.clone());
        }
        // A reset after ClientHello is also a connection reset; record it separately.
        if matches!(direct.tls, Some(TlsOutcome::Reset)) {
            findings.push(Finding::ConnectionReset {
                detail: "Connection reset after the ClientHello was sent (distinct from a reset during the TCP handshake).".into(),
            });
        }
    }
    if direct.quic_responded == Some(false) {
        findings.push(Finding::QuicBlocking {
            detail: format!("{domain}:443 did not answer a QUIC version-negotiation probe over UDP 443. Servers that block QUIC will fall back to TCP if QUIC is blocked locally."),
        });
    }

    let bypass_tls_ok = report.bypass_engaged && tls_ok(&report.with_bypass);
    let direct_tls_ok = tls_ok(direct);
    let bypass_broken = report.bypass_engaged && !bypass_tls_ok;

    let primary: Finding;
    if bypass_tls_ok && !direct_tls_ok {
        primary = Finding::BypassEffective {
            detail: format!(
                "Without bypass the TLS handshake to {domain} failed; with the active profile a ServerHello was received. The DPI filter is being bypassed on this connection."
            ),
        };
        can_help = true;
        recommendation = "Keep the engine running. If other sites are still affected, run Auto-tune for those domains — the best strategy can differ per domain and network.".to_string();
        findings.insert(0, primary.clone());
    } else if bypass_tls_ok && direct_tls_ok {
        primary = Finding::NoFilteringDetected {
            detail: format!("TLS to {domain} succeeded both with and without the bypass; no DPI interference was observed for this domain."),
        };
        can_help = false;
        recommendation = "Nothing to fix for this domain from this network.".into();
        findings.insert(0, primary.clone());
    } else if bypass_broken {
        // The active strategy did not produce a ServerHello.
        let ip_blocked = direct_ip_timeout || direct_tcp_reset || direct_tcp_refused
            || matches!(report.with_bypass.tcp, Some(TcpOutcome::TimedOut) | Some(TcpOutcome::Reset) | Some(TcpOutcome::Refused));
        primary = Finding::BypassIneffective {
            detail: format!(
                "The active profile ('{}') did not get a ServerHello from {domain}. {}",
                report.active_profile.as_deref().unwrap_or("unnamed"),
                if direct_tls_ok { "Notably, direct TLS succeeded, so this strategy may be breaking the connection — try another profile." }
                else { "DPI may be using a different technique for this domain/network; try another strategy via Auto-tune." }
            ),
        };
        if ip_blocked {
            can_help = false;
            recommendation = format!(
                "TCP to {domain}:443 is blocked/reset before TLS, so local packet manipulation cannot help. Use a different network or a tunnel/VPN if you need access."
            );
        } else {
            can_help = true;
            recommendation = format!(
                "Run Auto-tune against {domain} (start the engine first), and make sure DNS over HTTPS is enabled if DNS tampering was detected."
            );
        }
        findings.insert(0, primary.clone());
    } else if direct_ip_timeout || direct_tcp_reset || direct_tcp_refused {
        let rec = if direct_ip_timeout {
            format!("Local packet manipulation cannot help while {domain} is blocked at the IP level. Try a different network or a tunnel/VPN if you need access.")
        } else {
            "The TCP handshake itself is being reset/refused. This tool only alters packets after a connection exists, so it cannot help here.".to_string()
        };
        let existing = findings
            .iter()
            .find(|f| matches!(f, Finding::IpBlocking { .. } | Finding::ConnectionReset { .. }))
            .cloned()
            .unwrap_or(Finding::Inconclusive { detail: "probe failed".into() });
        primary = existing;
        can_help = false;
        recommendation = rec;
        findings.insert(0, primary.clone());
    } else if let Some(f) = &direct_tls_failure {
        if !matches!(f, Finding::Inconclusive { .. }) {
            primary = f.clone();
            can_help = true;
            recommendation = format!(
                "Start the engine (or run Auto-tune) for {domain}. {}The engine is currently not applying a strategy to this domain.",
                if dns_finding.is_some() { "Also enable DNS over HTTPS: the system DNS answer looks tampered. " } else { "" }
            );
            findings.insert(0, primary.clone());
        } else {
            primary = f.clone();
            can_help = false;
            recommendation = "The probe failed for a local reason; check connectivity and rerun diagnostics.".into();
            findings.insert(0, primary.clone());
        }
    } else if let Some(f) = &dns_finding {
        primary = f.clone();
        can_help = true;
        recommendation = "Enable DNS over HTTPS in the app: the system resolver's answers differ from a trustworthy DoH resolver.".into();
        findings.insert(0, primary.clone());
    } else if !tls_ok(direct) {
        primary = Finding::Inconclusive {
            detail: format!("Not enough probe data for {domain} (TLS probe did not complete)."),
        };
        can_help = false;
        recommendation = "Run the diagnosis again with the engine running and the domain in the include list.".into();
        findings.insert(0, primary.clone());
    } else {
        // TLS works directly but QUIC was blocked.
        if matches!(findings.first(), Some(Finding::QuicBlocking { .. })) {
            primary = findings[0].clone();
            can_help = true;
            recommendation = format!(
                "Enable 'Block QUIC (UDP 443)' so {domain} uses TCP, which the desync engine can handle."
            );
        } else {
            primary = Finding::NoFilteringDetected {
                detail: format!("No DNS tampering, SNI filtering, resets or QUIC blocking were detected for {domain}."),
            };
            can_help = false;
            recommendation = "No action needed for this domain from this network.".into();
            findings.insert(0, primary.clone());
        }
    }

    if findings.is_empty() {
        findings.push(primary.clone());
    }
    let summary = format!("{}: {}", primary.title(), primary.detail());
    Diagnosis {
        domain,
        primary,
        findings,
        can_local_help: can_help,
        summary,
        recommendation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn report(direct: ProbeSet, bypass: ProbeSet, engaged: bool, dns: DnsCheck) -> ProbeReport {
        ProbeReport {
            domain: "www.youtube.com".into(),
            dns,
            direct,
            with_bypass: bypass,
            bypass_engaged: engaged,
            active_profile: Some("fake_ttl_split".into()),
        }
    }

    fn good_dns() -> DnsCheck {
        DnsCheck {
            system_ips: vec![ip("142.250.185.78")],
            doh_ips: vec![ip("142.250.185.78")],
            system_error: None,
            doh_error: None,
        }
    }

    fn connected() -> ProbeSet {
        ProbeSet { tcp: Some(TcpOutcome::Connected), tls: None, quic_responded: None }
    }

    #[test]
    fn sni_filtering_detected_without_bypass() {
        let mut direct = connected();
        direct.tls = Some(TlsOutcome::Reset);
        direct.quic_responded = Some(false);
        let d = classify(&report(direct, ProbeSet::default(), false, good_dns()));
        assert!(matches!(d.primary, Finding::SniFiltering { .. }));
        assert!(d.can_local_help);
        assert!(d.findings.iter().any(|f| matches!(f, Finding::QuicBlocking { .. })));
        assert!(d.findings.iter().any(|f| matches!(f, Finding::ConnectionReset { .. })));
    }

    #[test]
    fn bypass_effective() {
        let mut direct = connected();
        direct.tls = Some(TlsOutcome::TimedOut);
        let mut bypass = connected();
        bypass.tls = Some(TlsOutcome::ServerHello);
        let d = classify(&report(direct, bypass, true, good_dns()));
        assert!(matches!(d.primary, Finding::BypassEffective { .. }));
        assert!(d.can_local_help);
    }

    #[test]
    fn ip_blocking_cannot_be_helped() {
        let direct = ProbeSet { tcp: Some(TcpOutcome::TimedOut), tls: None, quic_responded: Some(false) };
        let d = classify(&report(direct, ProbeSet::default(), false, good_dns()));
        assert!(matches!(d.primary, Finding::IpBlocking { .. }));
        assert!(!d.can_local_help);
        assert!(d.recommendation.contains("cannot help"));
    }

    #[test]
    fn ip_block_still_reported_when_bypass_fails() {
        let direct = ProbeSet { tcp: Some(TcpOutcome::TimedOut), tls: None, quic_responded: Some(false) };
        let bypass = ProbeSet { tcp: Some(TcpOutcome::TimedOut), tls: None, quic_responded: None };
        let d = classify(&report(direct, bypass, true, good_dns()));
        assert!(matches!(d.primary, Finding::BypassIneffective { .. }));
        assert!(!d.can_local_help);
        assert!(d.recommendation.contains("cannot help"));
    }

    #[test]
    fn dns_tampering_with_poisoned_answer() {
        let dns = DnsCheck {
            system_ips: vec![ip("10.10.34.35")],
            doh_ips: vec![ip("142.250.185.78")],
            system_error: None,
            doh_error: None,
        };
        let mut direct = connected();
        direct.tls = Some(TlsOutcome::Reset);
        let d = classify(&report(direct, ProbeSet::default(), false, dns));
        assert!(d.findings.iter().any(|f| matches!(f, Finding::DnsTampering { .. })));
        assert!(matches!(d.primary, Finding::SniFiltering { .. }));
        assert!(d.recommendation.contains("DNS over HTTPS"));
    }

    #[test]
    fn quic_only_block_is_actionable() {
        let mut direct = connected();
        direct.tls = Some(TlsOutcome::ServerHello);
        direct.quic_responded = Some(false);
        let d = classify(&report(direct, ProbeSet::default(), false, good_dns()));
        assert!(matches!(d.primary, Finding::QuicBlocking { .. }));
        assert!(d.can_local_help);
    }

    #[test]
    fn nothing_wrong() {
        let mut direct = connected();
        direct.tls = Some(TlsOutcome::ServerHello);
        direct.quic_responded = Some(true);
        let d = classify(&report(direct, ProbeSet::default(), false, good_dns()));
        assert!(matches!(d.primary, Finding::NoFilteringDetected { .. }));
        assert!(!d.can_local_help);
    }

    #[test]
    fn connection_reset_at_handshake_not_helpable() {
        let direct = ProbeSet { tcp: Some(TcpOutcome::Reset), tls: None, quic_responded: None };
        let d = classify(&report(direct, ProbeSet::default(), false, good_dns()));
        assert!(matches!(d.primary, Finding::ConnectionReset { .. }));
        assert!(!d.can_local_help);
    }

    #[test]
    fn ineffective_bypass_names_the_active_profile() {
        let mut direct = connected();
        direct.tls = Some(TlsOutcome::ServerHello);
        let bypass = ProbeSet { tcp: Some(TcpOutcome::Connected), tls: Some(TlsOutcome::Reset), quic_responded: None };
        let d = classify(&report(direct, bypass, true, good_dns()));
        assert!(d.primary.detail().contains("('fake_ttl_split')"), "{}", d.primary.detail());
    }

    #[test]
    fn bypass_breaking_working_connection_is_flagged() {
        let mut direct = connected();
        direct.tls = Some(TlsOutcome::ServerHello);
        let bypass = ProbeSet { tcp: Some(TcpOutcome::Connected), tls: Some(TlsOutcome::Reset), quic_responded: None };
        let d = classify(&report(direct, bypass, true, good_dns()));
        assert!(matches!(d.primary, Finding::BypassIneffective { .. }));
        assert!(d.can_local_help);
        assert!(d.primary.detail().contains("try another profile"));
    }
}
