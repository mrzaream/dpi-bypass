//! Per-domain include/exclude rules.

/// Normalise a host name: lowercase, strip port and trailing dot.
pub fn normalize_host(host: &str) -> String {
    let h = host.trim();
    let h = match h.rfind(':') {
        // Keep IPv6 literals intact; host names cannot contain ':'.
        Some(i) if !h[..i].contains(':') && h[i + 1..].chars().all(|c| c.is_ascii_digit()) => &h[..i],
        _ => h,
    };
    h.trim_end_matches('.').to_ascii_lowercase()
}

fn pattern_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let p = p.trim_end_matches('.');
    if p.is_empty() {
        return false;
    }
    if p == "*" {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        // Subdomains only, e.g. *.youtube.com matches www.youtube.com.
        return host.len() > suffix.len() + 1 && host.ends_with(suffix) && host.as_bytes()[host.len() - suffix.len() - 1] == b'.';
    }
    // Plain pattern matches the domain itself and any subdomain.
    host == p || (host.len() > p.len() && host.ends_with(p) && host.as_bytes()[host.len() - p.len() - 1] == b'.')
}

#[derive(Debug, Clone, Default)]
pub struct DomainRules {
    include: Vec<String>,
    exclude: Vec<String>,
}

impl DomainRules {
    pub fn new(include: &[String], exclude: &[String]) -> Self {
        Self { include: include.to_vec(), exclude: exclude.to_vec() }
    }

    /// True if traffic for this host should be processed by the strategy engine.
    /// Exclusions always win. An empty include list means "all hosts".
    pub fn is_included(&self, host: &str) -> bool {
        let h = normalize_host(host);
        if h.is_empty() {
            return false;
        }
        if self.exclude.iter().any(|p| pattern_matches(p, &h)) {
            return false;
        }
        if self.include.is_empty() {
            return true;
        }
        self.include.iter().any(|p| pattern_matches(p, &h))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn include_subdomains_and_exclusions() {
        let r = DomainRules::new(&v(&["youtube.com", "x.com", "*.twimg.com"]), &v(&["ads.youtube.com"]));
        assert!(r.is_included("youtube.com"));
        assert!(r.is_included("WWW.YouTube.com."));
        assert!(r.is_included("pbs.twimg.com"));
        assert!(!r.is_included("twimg.com"));
        assert!(!r.is_included("ads.youtube.com"));
        assert!(!r.is_included("example.com"));
        assert!(!r.is_included("notyoutube.com"));
    }

    #[test]
    fn empty_include_means_everything_except_excluded() {
        let r = DomainRules::new(&[], &v(&["bank.example"]));
        assert!(r.is_included("anything.example"));
        assert!(!r.is_included("bank.example"));
        assert!(!r.is_included(""));
    }

    #[test]
    fn normalize_strips_port() {
        assert_eq!(normalize_host("X.com:443"), "x.com");
        assert_eq!(normalize_host("  WWW.Example.COM.  "), "www.example.com");
    }
}

impl DomainRules {
    /// True when no include/exclude list restricts anything, i.e. traffic
    /// whose host name could not be parsed may still be processed.
    pub fn allows_unknown(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }

    pub fn has_include_list(&self) -> bool {
        !self.include.is_empty()
    }
}
