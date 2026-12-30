//! Persistent configuration shared by the service, the GUI and tests.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::autotune;
use crate::strategy::Strategy;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct DohConfig {
    pub enabled: bool,
    /// RFC 8484 endpoint (POST, application/dns-message).
    pub url: String,
    pub timeout_ms: u32,
    /// Maximum number of cached answers.
    pub cache_entries: usize,
}

impl Default for DohConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            url: "https://cloudflare-dns.com/dns-query".into(),
            timeout_ms: 2500,
            cache_entries: 256,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    /// Domains whose TLS/HTTP traffic is processed. Empty = all domains.
    pub include_domains: Vec<String>,
    /// Domains never touched (exclusions win over inclusions).
    pub exclude_domains: Vec<String>,
    /// Active desync strategy (inline so configs stay portable).
    pub strategy: Strategy,
    /// network id -> strategy preset name, filled by Auto-tune.
    pub network_profiles: BTreeMap<String, String>,
    /// Drop outbound UDP/443 to force TCP (QUIC) fallback.
    pub quic_block: bool,
    pub doh: DohConfig,
    /// When false (default) domain names are never written to logs.
    pub log_domains: bool,
    /// Default decoy SNI / Host used for fake packets.
    pub decoy_host: String,
    pub max_flows: usize,
    /// How long (ms) a flow may buffer segment(s) waiting for a complete ClientHello.
    pub hold_timeout_ms: u64,
    /// Maximum held TCP segments per flow before flushing.
    pub max_hold_segments: usize,
    /// Set by the GUI when the user enables "Start with Windows" (informational).
    pub start_with_windows: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            include_domains: [
                "youtube.com",
                "googlevideo.com",
                "ytimg.com",
                "youtube-nocookie.com",
                "x.com",
                "twitter.com",
                "twimg.com",
                "t.co",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            exclude_domains: Vec::new(),
            strategy: autotune::default_strategy(),
            network_profiles: BTreeMap::new(),
            quic_block: true,
            doh: DohConfig::default(),
            log_domains: false,
            decoy_host: "www.microsoft.com".into(),
            max_flows: 2048,
            hold_timeout_ms: 250,
            max_hold_segments: 8,
            start_with_windows: false,
        }
    }
}

impl Config {
    /// Clamp numeric settings into safe bounds and repair empty strings.
    pub fn sanitized(mut self) -> Self {
        self.max_flows = self.max_flows.clamp(64, 8192);
        self.hold_timeout_ms = self.hold_timeout_ms.clamp(50, 2000);
        self.max_hold_segments = self.max_hold_segments.clamp(1, 24);
        self.doh.timeout_ms = self.doh.timeout_ms.clamp(500, 10_000);
        self.doh.cache_entries = self.doh.cache_entries.clamp(16, 2048);
        if self.decoy_host.trim().is_empty() || !crate::tls::valid_hostname(self.decoy_host.trim()) {
            self.decoy_host = "www.microsoft.com".into();
        } else {
            self.decoy_host = self.decoy_host.trim().to_ascii_lowercase();
        }
        if !self.doh.url.starts_with("https://") {
            self.doh.url = DohConfig::default().url;
        }
        if self.strategy.name.trim().is_empty() {
            self.strategy.name = "custom".into();
        }
        for d in &mut self.include_domains {
            *d = d.trim().to_ascii_lowercase();
        }
        for d in &mut self.exclude_domains {
            *d = d.trim().to_ascii_lowercase();
        }
        self.include_domains.retain(|d| !d.is_empty());
        self.exclude_domains.retain(|d| !d.is_empty());
        self
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".into())
    }

    pub fn from_json(text: &str) -> Result<Self, String> {
        serde_json::from_str::<Config>(text)
            .map(|c| c.sanitized())
            .map_err(|e| format!("invalid config: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_covers_affected_sites() {
        let c = Config::default();
        let rules = crate::rules::DomainRules::new(&c.include_domains, &c.exclude_domains);
        assert!(rules.is_included("www.youtube.com"));
        assert!(rules.is_included("x.com"));
        assert!(!c.log_domains);
        assert!(c.quic_block);
    }

    #[test]
    fn json_roundtrip_and_partial_json() {
        let c = Config::default();
        let back = Config::from_json(&c.to_json()).unwrap();
        assert_eq!(back, c);
        let partial = Config::from_json(r#"{"quic_block": false, "include_domains": ["Example.COM "]}"#).unwrap();
        assert!(!partial.quic_block);
        assert_eq!(partial.include_domains, vec!["example.com".to_string()]);
        assert_eq!(partial.strategy.name, c.strategy.name);
    }

    #[test]
    fn sanitize_clamps() {
        let c = Config {
            max_flows: 1,
            hold_timeout_ms: 5,
            decoy_host: "bad host".into(),
            doh: DohConfig { url: "http://insecure".into(), ..DohConfig::default() },
            ..Config::default()
        };
        let c = c.sanitized();
        assert_eq!(c.max_flows, 64);
        assert_eq!(c.hold_timeout_ms, 50);
        assert_eq!(c.decoy_host, "www.microsoft.com");
        assert!(c.doh.url.starts_with("https://"));
    }
}
