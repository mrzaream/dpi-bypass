//! DNS over HTTPS resolver abstraction (RFC 8484 POST, application/dns-message).

/// Blocking DoH transport. Implemented with WinHTTP on Windows.
pub trait DohResolver: Send + Sync {
    /// POST `wire_query` to the configured DoH endpoint, return the raw DNS
    /// wire-format response.
    fn post(&self, wire_query: &[u8]) -> Result<Vec<u8>, String>;
}

/// Resolver used on non-Windows builds or when DoH is disabled: always fails
/// so callers fall back to the system resolver.
pub struct NoDoh;

impl DohResolver for NoDoh {
    fn post(&self, _wire_query: &[u8]) -> Result<Vec<u8>, String> {
        Err("DoH is not available in this build".into())
    }
}

/// Split an `https://host[:port]/path` URL. Returns None for non-HTTPS URLs.
pub fn https_parts(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("https://")?;
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if host_port.is_empty() || host_port.contains('@') {
        return None;
    }
    let (host, port) = match host_port.rfind(':') {
        Some(i) if host_port[i + 1..].chars().all(|c| c.is_ascii_digit()) => {
            (&host_port[..i], host_port[i + 1..].parse::<u16>().ok()?)
        }
        _ => (host_port, 443),
    };
    if host.is_empty() || dpi_core::tls::valid_hostname(host) == false {
        return None;
    }
    if !path.starts_with('/') {
        return None;
    }
    Some((host.to_string(), port, path.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urls() {
        assert_eq!(
            https_parts("https://cloudflare-dns.com/dns-query"),
            Some(("cloudflare-dns.com".into(), 443, "/dns-query".into()))
        );
        assert_eq!(
            https_parts("https://dns.google:8443/resolve?x=1"),
            Some(("dns.google".into(), 8443, "/resolve?x=1".into()))
        );
        assert!(https_parts("http://cloudflare-dns.com/dns-query").is_none());
        assert!(https_parts("https://user@evil.com/dns-query").is_none());
        assert!(https_parts("https:///nohost").is_none());
    }
}
