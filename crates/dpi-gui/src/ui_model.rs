//! Platform-independent GUI logic: mapping between the config, the form
//! fields and the status/log text. Unit-tested on any host; the Win32 layer
//! only moves strings and clicks between these functions and real controls.

use dpi_core::autotune;
use dpi_core::config::Config;
use dpi_core::ipc::StatusInfo;
use dpi_core::rules::normalize_host;
use dpi_core::Strategy;

/// Normalise one user-typed domain: strip scheme, path, query, port and
/// trailing dot; lowercase. Returns "" for anything unusable.
pub fn clean_domain(raw: &str) -> String {
    let t = raw.trim().to_ascii_lowercase();
    let t = t.strip_prefix("https://").or_else(|| t.strip_prefix("http://")).unwrap_or(&t);
    let t = t.split(['/', '?', '#']).next().unwrap_or(t);
    let h = normalize_host(t);
    if h.is_empty() || h.len() > 253 || h.chars().any(|c| c.is_whitespace() || c == ',' || c == ';') {
        return String::new();
    }
    h
}

/// Split a multiline edit field into a sorted, de-duplicated domain list.
pub fn lines_to_domains(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for piece in text.split(['\n', '\r', ',', ';']) {
        let d = clean_domain(piece);
        if !d.is_empty() && !out.contains(&d) && out.len() < 256 {
            out.push(d);
        }
    }
    out.sort();
    out
}

/// Render a domain list for the multiline edit field (sorted, deduplicated).
pub fn domains_to_lines(list: &[String]) -> String {
    let mut v: Vec<String> = list.iter().map(|s| clean_domain(s)).filter(|s| !s.is_empty()).collect();
    v.sort();
    v.dedup();
    v.join("\r\n")
}

/// Values read from the form controls.
#[derive(Debug, Clone, PartialEq)]
pub struct UiForm {
    pub include_text: String,
    pub exclude_text: String,
    pub quic_block: bool,
    pub doh_enabled: bool,
    pub log_domains: bool,
    pub start_with_windows: bool,
    /// Index into `autotune::presets()`.
    pub strategy_index: usize,
}

pub fn form_from_config(cfg: &Config) -> UiForm {
    let presets = autotune::presets();
    let strategy_index = presets.iter().position(|p| p.name == cfg.strategy.name).unwrap_or(0);
    UiForm {
        include_text: domains_to_lines(&cfg.include_domains),
        exclude_text: domains_to_lines(&cfg.exclude_domains),
        quic_block: cfg.quic_block,
        doh_enabled: cfg.doh.enabled,
        log_domains: cfg.log_domains,
        start_with_windows: cfg.start_with_windows,
        strategy_index,
    }
}

/// Build the new config from the current config plus the form values. The
/// DoH endpoint URL and all unshown settings are preserved.
pub fn config_from_form(base: &Config, form: &UiForm) -> Config {
    let mut cfg = base.clone();
    cfg.include_domains = lines_to_domains(&form.include_text);
    cfg.exclude_domains = lines_to_domains(&form.exclude_text);
    cfg.quic_block = form.quic_block;
    cfg.doh.enabled = form.doh_enabled;
    cfg.log_domains = form.log_domains;
    cfg.start_with_windows = form.start_with_windows;
    let presets = autotune::presets();
    if let Some(preset) = presets.get(form.strategy_index) {
        // Presets are stored as full Strategy values; keep the user's own
        // tuning parameters (decoy hostname, offsets) when the strategy kind
        // is unchanged, otherwise adopt the preset.
        if cfg.strategy.name == preset.name {
            // unchanged
        } else {
            cfg.strategy = preset.clone();
        }
    }
    cfg.sanitized()
}

/// Strategy names for the combo box.
pub fn strategy_names() -> Vec<String> {
    autotune::presets().into_iter().map(|p| p.name).collect()
}

/// Human-readable one-paragraph explanation of what the selected strategy does.
pub fn strategy_summary(strategy: &Strategy) -> String {
    use dpi_core::strategy::Step;
    let mut parts: Vec<String> = Vec::new();
    for step in &strategy.steps {
        match step {
            Step::Decoy(_) => parts.push("sends a decoy ClientHello (low TTL or invalid checksum) so the filter locks onto it".into()),
            Step::Segment(spec) => {
                parts.push(if spec.cuts.is_empty() && spec.fallback.is_empty() { "keeps the payload whole".into() } else { "splits the ClientHello / HTTP request".into() })
            }
            Step::Reorder(_) => parts.push("delivers segments out of order".into()),
            Step::TlsRecordFragment(_) => parts.push("splits the first TLS record".into()),
            Step::HttpHostVariation(_) => parts.push("varies the HTTP Host header".into()),
        }
    }
    if parts.is_empty() {
        "no packet transformation".into()
    } else {
        let mut seen: Vec<String> = Vec::new();
        for p in parts {
            if !seen.contains(&p) {
                seen.push(p);
            }
        }
        seen.join("; ")
    }
}

/// Multi-line status block shown at the top of the window.
pub fn status_text(status: &StatusInfo, connected: bool, service_error: Option<&str>) -> String {
    let mut s = String::new();
    if !connected {
        s.push_str("Service: NOT CONNECTED\r\n");
        if let Some(e) = service_error {
            s.push_str(e);
            s.push_str("\r\n");
        }
        s.push_str("Start the DpiBypass service (services.msc) or run install.ps1 as Administrator.");
        return s;
    }
    let st = &status.stats;
    s.push_str(&format!(
        "Bypass: {}    Strategy: {}    Network: {}\r\n",
        if status.running { "ON" } else { "OFF (all traffic passes untouched)" },
        status.active_profile,
        status.network_id
    ));
    s.push_str(&format!(
        "Since start: {} flows bypassed, {} passed untouched, {} decoys, {} held flushed, {} QUIC dropped, {} DoH queries\r\n",
        st.flows_desynced, st.flows_excluded, st.decoys_sent, st.hold_flushed, st.quic_dropped, st.doh_queries
    ));
    s.push_str(&format!(
        "WinDivert {}   uptime {}s   packets seen {}   injected re-captures {}",
        status.windivert_version,
        status.uptime_s,
        st.packets_seen,
        st.injected_recaptures
    ));
    if let Some(e) = &status.last_error {
        s.push_str("\r\nLast error: ");
        s.push_str(e);
    }
    s
}

/// Append the new tail of the log to the text already in the log box. The
/// service returns the last N lines; we only append the suffix that is not
/// already shown, keyed on the last line we displayed.
pub struct LogFollower {
    last_line: Option<String>,
}

impl Default for LogFollower {
    fn default() -> Self {
        Self::new()
    }
}

impl LogFollower {
    pub fn new() -> Self {
        Self { last_line: None }
    }

    /// Returns the text to append (empty if nothing new), and remembers the
    /// new last line.
    pub fn update(&mut self, tail: &[String]) -> String {
        let Some(new_last) = tail.last() else {
            // Log was cleared.
            self.last_line = None;
            return String::new();
        };
        let start = match &self.last_line {
            None => 0,
            Some(last) => match tail.iter().rposition(|l| l == last) {
                Some(i) => i + 1,
                // Not found (rotated/truncated): print everything we have.
                None => 0,
            },
        };
        self.last_line = Some(new_last.clone());
        let mut out = String::new();
        for line in &tail[start..] {
            out.push_str(line);
            out.push_str("\r\n");
        }
        // The box is limited so it cannot grow without bound.
        if out.len() > 64 * 1024 {
            let cut = out.len() - 64 * 1024;
            out = out[cut..].to_string();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dpi_core::ipc::StatusInfo;

    #[test]
    fn domain_text_parsing() {
        let text = "YouTube.com\r\n\r\nhttps://x.com/some/path\r\n  twitter.com:443 , youtube.com\n*bad host*\nhost/path";
        let list = lines_to_domains(text);
        assert_eq!(list, vec!["host".to_string(), "twitter.com".to_string(), "x.com".to_string(), "youtube.com".to_string()]);
        assert_eq!(domains_to_lines(&list), "host\r\ntwitter.com\r\nx.com\r\nyoutube.com");
        assert_eq!(clean_domain("  https://WWW.Example.org./x?y=1 "), "www.example.org");
        assert_eq!(clean_domain("*.youtube.com"), "*.youtube.com");
        assert!(clean_domain("bad host").is_empty());
        // Duplicates removed, sorted, blank lines ignored.
        assert_eq!(lines_to_domains("\n\n  \nB.com\na.com\nb.com"), vec!["a.com".to_string(), "b.com".to_string()]);
    }

    #[test]
    fn domain_count_is_capped() {
        let text: String = (0..400).map(|i| format!("d{i}.example\n")).collect();
        let list = lines_to_domains(&text);
        assert!(list.len() <= 256);
    }

    #[test]
    fn form_roundtrip_preserves_settings() {
        let mut cfg = Config {
            include_domains: vec!["youtube.com".into(), "x.com".into()],
            exclude_domains: vec!["mybank.com".into()],
            ..Config::default()
        };
        cfg.doh.url = "https://dns.example/dns-query".into();
        cfg.quic_block = false;
        let mut form = form_from_config(&cfg);
        assert_eq!(form.include_text, "x.com\r\nyoutube.com");
        assert_eq!(form.exclude_text, "mybank.com");
        // Edit the form.
        form.include_text += "\r\ninstagram.com";
        form.exclude_text = String::new();
        form.quic_block = true;
        form.doh_enabled = true;
        form.log_domains = false;
        form.start_with_windows = true;
        let idx = autotune::presets().iter().position(|p| p.name == "full_combo").unwrap();
        form.strategy_index = idx;
        let new_cfg = config_from_form(&cfg, &form);
        assert_eq!(new_cfg.include_domains, vec!["instagram.com".to_string(), "x.com".to_string(), "youtube.com".to_string()]);
        assert!(new_cfg.exclude_domains.is_empty());
        assert!(new_cfg.quic_block && new_cfg.doh.enabled && new_cfg.start_with_windows);
        assert_eq!(new_cfg.strategy.name, "full_combo");
        // Unshown settings survive.
        assert_eq!(new_cfg.doh.url, "https://dns.example/dns-query");
        assert!(!new_cfg.log_domains);
        // Round-trip again is stable.
        let form2 = form_from_config(&new_cfg);
        let again = config_from_form(&new_cfg, &form2);
        assert_eq!(again, new_cfg);
    }

    #[test]
    fn strategy_list_and_summary() {
        let names = strategy_names();
        assert!(!names.is_empty());
        assert!(names.iter().any(|n| n == "split_sni"));
        let s = autotune::find_preset("full_combo").unwrap();
        let summary = strategy_summary(&s);
        assert!(summary.contains("decoy"));
        let s0 = autotune::find_preset("passthrough_observe").or_else(|| autotune::presets().first().cloned()).unwrap();
        assert!(!strategy_summary(&s0).is_empty());
    }

    #[test]
    fn status_text_states() {
        let mut st = StatusInfo {
            running: true,
            active_profile: "split_sni".into(),
            network_id: "gw-1".into(),
            uptime_s: 5,
            stats: Default::default(),
            last_error: None,
            windivert_version: "2.2.2 (A)".into(),
        };
        let t = status_text(&st, true, None);
        assert!(t.contains("Bypass: ON"));
        assert!(t.contains("split_sni"));
        st.running = false;
        st.last_error = Some("driver missing".into());
        let t = status_text(&st, true, None);
        assert!(t.contains("OFF"));
        assert!(t.contains("driver missing"));
        let t = status_text(&st, false, Some("pipe not found"));
        assert!(t.contains("NOT CONNECTED"));
        assert!(t.contains("pipe not found"));
        assert!(t.contains("install.ps1"));
    }

    #[test]
    fn log_follower_appends_only_new_lines() {
        let mut f = LogFollower::new();
        let tail1 = vec!["a".to_string(), "b".to_string()];
        assert_eq!(f.update(&tail1), "a\r\nb\r\n");
        // Same tail again: nothing new.
        assert_eq!(f.update(&tail1), "");
        // Grown tail (service keeps the last N).
        let tail2 = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        assert_eq!(f.update(&tail2), "c\r\n");
        // Shifted window (old lines dropped by the ring): last line still found.
        let tail3 = vec!["c".to_string(), "d".to_string()];
        assert_eq!(f.update(&tail3), "d\r\n");
        // Cleared.
        assert_eq!(f.update(&[]), "");
        assert_eq!(f.update(&["x".to_string()]), "x\r\n");
    }
}
