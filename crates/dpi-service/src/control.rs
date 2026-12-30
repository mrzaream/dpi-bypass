//! Control plane: turns IPC requests into engine/config actions, diagnostics
//! and auto-tune runs. Platform-independent; the Windows binary only wraps it
//! in a named-pipe server.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use dpi_core::autotune::{self, RankedStrategy, TrialResult};
use dpi_core::diagnostics::{Diagnosis, ProbeReport, ProbeSet, TcpOutcome, TlsOutcome};
use dpi_core::engine::TrialOverride;
use dpi_core::ipc::{AutotuneReport, Request, Response, StatusInfo};
use dpi_core::rules::normalize_host;
use dpi_core::Strategy;

use crate::config_store::ConfigStore;
use crate::doh::DohResolver;
use crate::probe;
use crate::runner::Shared;

/// Network measurements needed by diagnostics and Auto-tune. Abstracted so
/// the control plane can be unit-tested without touching the network.
pub trait NetProbe: Send + Sync {
    fn system_ips(&self, domain: &str) -> Result<Vec<IpAddr>, String>;
    fn doh_ips(&self, domain: &str, qtype: u16) -> Result<Vec<IpAddr>, String>;
    /// TCP+TLS probe of `ip:443` for `domain`. The engine has already been
    /// configured (trial override or passthrough) before this call; `strategy`
    /// names the strategy it is applying (None = untouched).
    fn tls_probe(&self, domain: &str, ip: IpAddr, strategy: Option<&str>) -> (TcpOutcome, TlsOutcome);
    fn quic_probe(&self, ip: IpAddr) -> Option<bool>;
}

/// Real network probe using std::net and the configured DoH resolver.
pub struct SystemNetProbe {
    pub resolver: Arc<dyn DohResolver>,
}

const PROBE_TIMEOUT_MS: u64 = 2500;

impl NetProbe for SystemNetProbe {
    fn system_ips(&self, domain: &str) -> Result<Vec<IpAddr>, String> {
        probe::resolve_system(domain, std::time::Duration::from_millis(3500))
    }

    fn doh_ips(&self, domain: &str, qtype: u16) -> Result<Vec<IpAddr>, String> {
        let resolver = &self.resolver;
        probe::resolve_doh(domain, qtype, &|wire| resolver.post(wire))
    }

    fn tls_probe(&self, domain: &str, ip: IpAddr, _strategy: Option<&str>) -> (TcpOutcome, TlsOutcome) {
        probe::tcp_tls_probe(ip, domain, 443, std::time::Duration::from_millis(PROBE_TIMEOUT_MS))
    }

    fn quic_probe(&self, ip: IpAddr) -> Option<bool> {
        probe::quic_probe(ip, std::time::Duration::from_millis(1500))
    }
}

pub struct Control {
    pub shared: Arc<Mutex<Shared>>,
    pub resolver: Arc<dyn DohResolver>,
    pub store: ConfigStore,
    pub probe: Arc<dyn NetProbe>,
    /// Applies the "start with Windows" setting (service start type). None in
    /// tests / on non-Windows builds.
    pub set_start_with_windows: Option<Arc<dyn Fn(bool) -> Result<(), String> + Send + Sync>>,
    /// How many domains auto-tune / diagnostics will test at most.
    pub max_domains_per_run: usize,
}

/// Accept user input like "https://www.YouTube.com/watch?v=1", "x.com:443",
/// " www.example.org. " and reduce it to the bare lowercase host.
pub fn clean_domain_input(input: &str) -> String {
    let t = input.trim().to_ascii_lowercase();
    let t = t.strip_prefix("https://").or_else(|| t.strip_prefix("http://")).unwrap_or(&t);
    let t = t.split(['/', '?', '#']).next().unwrap_or(t);
    normalize_host(t)
}


impl Control {
    pub fn handle(&self, req: Request) -> Response {
        match req {
            Request::Ping => Response::Pong,
            Request::Status => Response::Status { status: self.status() },
            Request::Start => self.set_running(true),
            Request::Stop => self.set_running(false),
            Request::GetConfig => Response::Config { config: self.shared.lock().unwrap_or_else(|e| e.into_inner()).config.clone() },
            Request::SetConfig { config } => self.set_config(config),
            Request::Autotune { domains, attempts } => self.autotune(domains, attempts),
            Request::Diagnose { domains } => self.diagnose(domains),
            Request::TailLog { lines } => {
                let guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                Response::Log { lines: guard.log.tail(lines.clamp(1, 400)) }
            }
            Request::ClearLog => {
                let guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                guard.log.clear();
                Response::Ok
            }
        }
    }

    fn status(&self) -> StatusInfo {
        let guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        // Make sure the engine's suspended flag matches `running` even if a
        // previous request was interrupted.
        StatusInfo {
            running: guard.running,
            active_profile: guard.config.strategy.name.clone(),
            network_id: guard.network_id.clone(),
            uptime_s: guard.started.elapsed().as_secs(),
            stats: guard.engine.stats().clone(),
            last_error: guard.last_error.clone(),
            windivert_version: guard.windivert_version.clone(),
        }
    }

    fn set_running(&self, on: bool) -> Response {
        let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        guard.set_running(on);
        guard.log.info(if on { "bypass started" } else { "bypass stopped (pass-through)" });
        Response::Status { status: StatusInfo {
            running: guard.running,
            active_profile: guard.config.strategy.name.clone(),
            network_id: guard.network_id.clone(),
            uptime_s: guard.started.elapsed().as_secs(),
            stats: guard.engine.stats().clone(),
            last_error: guard.last_error.clone(),
            windivert_version: guard.windivert_version.clone(),
        } }
    }

    fn set_config(&self, incoming: dpi_core::Config) -> Response {
        let cfg = incoming.sanitized();
        let (sww_changed, new_sww) = {
            let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            let changed = guard.config.start_with_windows != cfg.start_with_windows;
            guard.config = cfg.clone();
            guard.engine.apply_config(&cfg);
            guard.log.info(&format!("config updated: strategy={} include={} exclude={} quic_block={} doh={}", cfg.strategy.name, cfg.include_domains.len(), cfg.exclude_domains.len(), cfg.quic_block, cfg.doh.enabled));
            (changed, cfg.start_with_windows)
        };
        let save = self.store.save(&cfg);
        if let Err(e) = &save {
            let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            guard.last_error = Some(format!("saving config failed: {e}"));
            guard.log.error(&format!("saving config failed: {e}"));
            return Response::Error { message: format!("config applied but could not be saved: {e}") };
        }
        if sww_changed {
            if let Some(f) = &self.set_start_with_windows {
                if let Err(e) = f(new_sww) {
                    self.shared.lock().unwrap_or_else(|e| e.into_inner()).log.warn(&format!("start-with-Windows not changed: {e}"));
                }
            }
        }
        Response::Config { config: cfg }
    }

    fn pick_domains(&self, requested: Vec<String>, fallback_to_include: bool) -> Result<Vec<String>, String> {
        let mut domains: Vec<String> = requested.into_iter().map(|d| clean_domain_input(&d)).filter(|d| !d.is_empty() && !d.contains(char::is_whitespace)).collect();
        if domains.is_empty() && fallback_to_include {
            domains = self.shared.lock().unwrap_or_else(|e| e.into_inner()).config.include_domains.clone();
        }
        domains.sort();
        domains.dedup();
        if domains.is_empty() {
            return Err("no domains given and the include list is empty".into());
        }
        let max = self.max_domains_per_run.clamp(1, 16);
        if domains.len() > max {
            domains.truncate(max);
        }
        Ok(domains)
    }

    fn resolve_target(&self, domain: &str) -> Result<Vec<IpAddr>, String> {
        match self.probe.system_ips(domain) {
            Ok(ips) if !ips.is_empty() => Ok(ips),
            Ok(_) => self.probe.doh_ips(domain, dpi_core::dns::TYPE_A),
            Err(_) => self.probe.doh_ips(domain, dpi_core::dns::TYPE_A),
        }
    }

    // -----------------------------------------------------------------------
    // Auto-tune
    // -----------------------------------------------------------------------

    fn autotune(&self, domains: Vec<String>, attempts: u32) -> Response {
        let domains = match self.pick_domains(domains, true) {
            Ok(d) => d,
            Err(e) => return Response::Error { message: e },
        };
        let attempts = attempts.clamp(1, 5);
        let running = self.shared.lock().unwrap_or_else(|e| e.into_inner()).running;
        if !running {
            return Response::Error { message: "Start the bypass before running Auto-tune (the engine must be engaged to test strategies).".into() };
        }
        {
            let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            guard.busy = Some("Auto-tune".into());
        }
        let report = self.run_autotune(&domains, attempts);
        {
            let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            guard.busy = None;
        }
        Response::Autotune { report }
    }

    fn run_autotune(&self, domains: &[String], attempts: u32) -> AutotuneReport {
        let network_id = self.shared.lock().unwrap_or_else(|e| e.into_inner()).network_id.clone();
        let presets = autotune::presets();
        // Resolve targets once per domain.
        let mut targets: Vec<(String, IpAddr)> = Vec::new();
        let mut unresolved: Vec<String> = Vec::new();
        for d in domains {
            match self.resolve_target(d) {
                Ok(ips) if !ips.is_empty() => {
                    let ip = ips.iter().find(|i| i.is_ipv4()).copied().unwrap_or(ips[0]);
                    targets.push((d.clone(), ip));
                }
                _ => unresolved.push(d.clone()),
            }
        }
        if targets.is_empty() {
            return AutotuneReport {
                network_id,
                domains: domains.to_vec(),
                trials: vec![],
                chosen: None,
                saved: false,
                message: format!("Could not resolve any of the test domains ({}). Check DNS/connectivity.", domains.join(", ")),
            };
        }
        let log = self.shared.lock().unwrap_or_else(|e| e.into_inner()).log.clone();
        log.info(&format!("auto-tune started: {} strategies x {} domains x {} attempts", presets.len(), targets.len(), attempts));

        let mut trials: Vec<TrialResult> = Vec::new();
        for preset in &presets {
            let mut successes = 0u32;
            let mut total = 0u32;
            let mut latencies: Vec<u64> = Vec::new();
            for (domain, ip) in &targets {
                for _ in 0..attempts {
                    self.set_trial(domain, Some(preset.clone()));
                    let t0 = Instant::now();
                    let (_tcp, tls) = self.probe.tls_probe(domain, *ip, Some(&preset.name));
                    let ms = t0.elapsed().as_millis() as u64;
                    self.clear_trial();
                    total += 1;
                    if matches!(tls, TlsOutcome::ServerHello) {
                        successes += 1;
                        latencies.push(ms);
                    }
                }
            }
            trials.push(TrialResult { strategy: preset.name.clone(), attempts: total, successes, latencies_ms: latencies });
        }
        let ranked: Vec<RankedStrategy> = autotune::rank(&trials);
        let chosen = ranked.first().map(|r| r.strategy.clone());
        let mut saved = false;
        let mut message;
        if let Some(name) = &chosen {
            if let Some(strat) = autotune::find_preset(name) {
                let cfg = {
                    let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                    guard.config.strategy = strat;
                    guard.config.network_profiles.insert(network_id.clone(), name.clone());
                    let snapshot = guard.config.clone();
                    guard.engine.apply_config(&snapshot);
                    snapshot
                };
                match self.store.save(&cfg) {
                    Ok(()) => {
                        saved = true;
                        message = format!(
                            "Best strategy for this network: {name} ({} of {} probes succeeded). Saved as the profile for {network_id} and applied.",
                            ranked[0].successes, ranked[0].attempts
                        );
                    }
                    Err(e) => message = format!("Best strategy: {name}, applied, but saving the profile failed: {e}"),
                }
                log.info(&format!("auto-tune finished: chose {name} (saved={saved})"));
            } else {
                message = format!("Ranked strategy {name} is not in the preset catalog; keeping the current strategy.");
            }
        } else {
            message = "No strategy succeeded against the test domains. The network may be blocking at IP level, or the engine is not intercepting traffic (check Status and the log).".into();
            log.warn("auto-tune finished: no strategy succeeded");
        }
        if !unresolved.is_empty() {
            message.push_str(&format!(" (Could not resolve: {}.)", unresolved.join(", ")));
        }
        AutotuneReport { network_id, domains: targets.into_iter().map(|(d, _)| d).collect(), trials: ranked, chosen, saved, message }
    }

    fn set_trial(&self, domain: &str, strategy: Option<Strategy>) {
        let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        guard.engine.set_suspended(false);
        guard.engine.set_trial(Some(TrialOverride { domain: domain.to_string(), strategy }));
    }

    fn clear_trial(&self) {
        let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        guard.engine.set_trial(None);
    }

    // -----------------------------------------------------------------------
    // Diagnostics
    // -----------------------------------------------------------------------

    fn diagnose(&self, domains: Vec<String>) -> Response {
        let domains = match self.pick_domains(domains, true) {
            Ok(d) => d,
            Err(e) => return Response::Error { message: e },
        };
        {
            let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            guard.busy = Some("Diagnostics".into());
        }
        let mut items: Vec<Diagnosis> = Vec::new();
        for d in &domains {
            items.push(self.diagnose_one(d));
        }
        {
            let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            guard.busy = None;
        }
        Response::Diagnoses { items }
    }

    fn diagnose_one(&self, domain: &str) -> Diagnosis {
        let (system_ips, system_error) = match self.probe.system_ips(domain) {
            Ok(ips) => (ips, None),
            Err(e) => (vec![], Some(e)),
        };
        let want_aaaa = !system_ips.is_empty() && !system_ips.iter().any(|i| i.is_ipv4());
        let qtype = if want_aaaa { dpi_core::dns::TYPE_AAAA } else { dpi_core::dns::TYPE_A };
        let (doh_ips, doh_error) = match self.probe.doh_ips(domain, qtype) {
            Ok(ips) => (ips, None),
            Err(e) => (vec![], Some(e)),
        };
        let dns = dpi_core::diagnostics::DnsCheck { system_ips: system_ips.clone(), doh_ips: doh_ips.clone(), system_error, doh_error };
        // Prefer the address the user's machine will actually connect to.
        let target: Option<IpAddr> = system_ips
            .iter()
            .find(|i| i.is_ipv4())
            .or_else(|| system_ips.first())
            .or_else(|| doh_ips.iter().find(|i| i.is_ipv4()))
            .or_else(|| doh_ips.first())
            .copied();

        let direct_set = match target {
            Some(ip) => self.probe_with_state(domain, ip, None),
            None => ProbeSet::default(),
        };

        let (running, active) = {
            let guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            (guard.running, guard.config.strategy.clone())
        };
        let (bypass_engaged, bypass_set) = match (running, target) {
            (true, Some(ip)) => (true, self.probe_with_state(domain, ip, Some(active.clone()))),
            _ => (false, ProbeSet::default()),
        };

        let report = ProbeReport { domain: domain.to_string(), dns, direct: direct_set, with_bypass: bypass_set, bypass_engaged };
        dpi_core::diagnostics::classify(&report)
    }

    /// Run TCP/TLS/QUIC probes while the engine passes the domain untouched
    /// (strategy None) or applies `strategy`.
    fn probe_with_state(&self, domain: &str, ip: IpAddr, strategy: Option<Strategy>) -> ProbeSet {
        self.set_trial(domain, strategy.clone());
        let name = strategy.as_ref().map(|s| s.name.as_str());
        let (tcp, tls) = self.probe.tls_probe(domain, ip, name);
        let quic = self.probe.quic_probe(ip);
        self.clear_trial();
        let _ = self.restore_engine_state();
        ProbeSet { tcp: Some(tcp), tls: Some(tls), quic_responded: quic }
    }

    fn restore_engine_state(&self) -> Option<()> {
        let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        let on = guard.running;
        guard.engine.set_suspended(!on);
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dpi_core::engine::Engine;
    use dpi_core::ipc::Response;
    use dpi_core::Config;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU32, Ordering};

    use crate::doh::DohResolver;
    use crate::logger::Logger;
    use crate::runner::Shared;

    struct NoDoh;
    impl DohResolver for NoDoh {
        fn post(&self, _q: &[u8]) -> Result<Vec<u8>, String> {
            Err("no doh".into())
        }
    }

    /// Simulated network: `good` lists the strategy names that defeat the
    /// simulated filter; `None` (direct) always fails like a blocked SNI.
    struct FakeProbe {
        good: Vec<&'static str>,
        seen: Mutex<Vec<Option<String>>>,
        calls: AtomicU32,
    }

    impl FakeProbe {
        fn new(good: &[&'static str]) -> Self {
            Self { good: good.iter().map(|s| *s).collect(), seen: Mutex::new(Vec::new()), calls: AtomicU32::new(0) }
        }
    }

    impl NetProbe for FakeProbe {
        fn system_ips(&self, domain: &str) -> Result<Vec<IpAddr>, String> {
            if domain == "unresolvable.invalid" {
                return Err("nxdomain".into());
            }
            Ok(vec![IpAddr::from([142, 250, 185, 78])])
        }
        fn doh_ips(&self, domain: &str, _qtype: u16) -> Result<Vec<IpAddr>, String> {
            if domain == "unresolvable.invalid" {
                return Err("nxdomain".into());
            }
            Ok(vec![IpAddr::from([142, 250, 185, 78])])
        }
        fn tls_probe(&self, domain: &str, _ip: IpAddr, strategy: Option<&str>) -> (TcpOutcome, TlsOutcome) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.seen.lock().unwrap().push(strategy.map(|s| s.to_string()));
            let ok = strategy.map(|s| self.good.iter().any(|g| *g == s)).unwrap_or(false);
            let _ = domain;
            if ok {
                (TcpOutcome::Connected, TlsOutcome::ServerHello)
            } else if strategy.is_none() {
                (TcpOutcome::Connected, TlsOutcome::Reset)
            } else {
                (TcpOutcome::Connected, TlsOutcome::Reset)
            }
        }
        fn quic_probe(&self, _ip: IpAddr) -> Option<bool> {
            Some(false)
        }
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("dpi-bypass-ctl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn control(dir: &std::path::Path, probe: Arc<dyn NetProbe>, include: &[&str]) -> Control {
        let mut cfg = Config::default();
        cfg.include_domains = include.iter().map(|s| s.to_string()).collect();
        cfg.doh.enabled = false;
        let engine = Engine::new(&cfg);
        let log = Arc::new(Logger::memory());
        let shared = Arc::new(Mutex::new(Shared {
            engine,
            config: cfg,
            log,
            network_id: "gw-192.168.1.1".into(),
            started: Instant::now(),
            last_error: None,
            running: true,
            windivert_version: "test".into(),
            doh_ok: 0,
            doh_failed: 0,
            busy: None,
        }));
        Control {
            shared,
            resolver: Arc::new(NoDoh),
            store: ConfigStore::new(dir),
            probe,
            set_start_with_windows: None,
            max_domains_per_run: 4,
        }
    }

    #[test]
    fn ping_status_start_stop() {
        let dir = temp_dir("ctl1");
        let c = control(&dir, Arc::new(FakeProbe::new(&[])), &["youtube.com"]);
        assert_eq!(c.handle(Request::Ping), Response::Pong);
        match c.handle(Request::Status) {
            Response::Status { status } => {
                assert!(status.running);
                assert_eq!(status.network_id, "gw-192.168.1.1");
                assert_eq!(status.windivert_version, "test");
            }
            other => panic!("{other:?}"),
        }
        match c.handle(Request::Stop) {
            Response::Status { status } => assert!(!status.running),
            other => panic!("{other:?}"),
        }
        // While stopped, Auto-tune refuses with a clear message.
        match c.handle(Request::Autotune { domains: vec![], attempts: 1 }) {
            Response::Error { message } => assert!(message.contains("Start the bypass")),
            other => panic!("{other:?}"),
        }
        match c.handle(Request::Start) {
            Response::Status { status } => assert!(status.running),
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_roundtrip_persists_and_applies() {
        let dir = temp_dir("ctl2");
        let c = control(&dir, Arc::new(FakeProbe::new(&[])), &["youtube.com"]);
        let mut cfg = match c.handle(Request::GetConfig) {
            Response::Config { config } => config,
            other => panic!("{other:?}"),
        };
        cfg.exclude_domains = vec!["bank.example".into()];
        cfg.quic_block = false;
        cfg.strategy = autotune::find_preset("split_sni").unwrap();
        match c.handle(Request::SetConfig { config: cfg.clone() }) {
            Response::Config { config } => assert_eq!(config.exclude_domains, vec!["bank.example".to_string()]),
            other => panic!("{other:?}"),
        }
        // A second control instance reading the same directory sees the saved config.
        let c2 = control(&dir, Arc::new(FakeProbe::new(&[])), &[]);
        let loaded = c2.store.load();
        assert_eq!(loaded.exclude_domains, vec!["bank.example".to_string()]);
        assert_eq!(loaded.strategy.name, "split_sni");
        assert!(!loaded.quic_block);
        // Engine was reconfigured (strategy applied).
        assert_eq!(c.shared.lock().unwrap().config.strategy.name, "split_sni");
        // Over-large values are clamped by sanitize().
        let mut wild = loaded.clone();
        wild.max_flows = 10_000_000;
        wild.hold_timeout_ms = 1;
        match c.handle(Request::SetConfig { config: wild }) {
            Response::Config { config } => {
                assert_eq!(config.max_flows, 8192);
                assert_eq!(config.hold_timeout_ms, 50);
            }
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn autotune_test_ranks_chooses_and_saves_profile() {
        let dir = temp_dir("ctl3");
        let probe = Arc::new(FakeProbe::new(&["split_sni_disorder", "fake_ttl_split"]));
        let c = control(&dir, probe.clone(), &["youtube.com", "x.com"]);
        let report = match c.handle(Request::Autotune { domains: vec![], attempts: 1 }) {
            Response::Autotune { report } => report,
            other => panic!("{other:?}"),
        };
        assert!(report.saved, "{}", report.message);
        assert_eq!(report.chosen.as_deref(), Some("fake_ttl_split"), "tie on success is broken alphabetically; got {:?}", report.trials);
        assert_eq!(report.domains, vec!["x.com".to_string(), "youtube.com".to_string()]);
        assert_eq!(report.trials.len(), 2);
        assert_eq!(report.trials[0].success_rate, 1.0);
        // Engine now uses the chosen strategy and profile is stored for the network.
        let guard = c.shared.lock().unwrap();
        assert_eq!(guard.config.strategy.name, "fake_ttl_split");
        assert_eq!(guard.config.network_profiles.get("gw-192.168.1.1").map(|s| s.as_str()), Some("fake_ttl_split"));
        assert!(guard.busy.is_none());
        drop(guard);
        // Persisted on disk.
        let saved = ConfigStore::new(&dir).load();
        assert_eq!(saved.strategy.name, "fake_ttl_split");
        assert_eq!(saved.network_profiles.get("gw-192.168.1.1").map(|s| s.as_str()), Some("fake_ttl_split"));
        // Trial overrides were set and cleared; every strategy was tried.
        assert!(probe.seen.lock().unwrap().iter().all(|s| s.is_some()));
        assert!(c.shared.lock().unwrap().engine.trial().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn autotune_handles_no_success_and_unresolvable() {
        let dir = temp_dir("ctl4");
        let c = control(&dir, Arc::new(FakeProbe::new(&[])), &["unresolvable.invalid"]);
        let report = match c.handle(Request::Autotune { domains: vec![], attempts: 1 }) {
            Response::Autotune { report } => report,
            other => panic!("{other:?}"),
        };
        assert!(!report.saved);
        assert!(report.chosen.is_none());
        assert!(report.message.contains("Could not resolve"), "{}", report.message);

        let c = control(&temp_dir("ctl4b"), Arc::new(FakeProbe::new(&[])), &["youtube.com"]);
        let report = match c.handle(Request::Autotune { domains: vec!["youtube.com".into()], attempts: 2 }) {
            Response::Autotune { report } => report,
            other => panic!("{other:?}"),
        };
        assert!(!report.saved);
        assert!(report.trials.is_empty(), "no strategy succeeded, so ranking is empty");
        assert!(report.message.contains("No strategy succeeded"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diagnose_reports_sni_filtering_and_bypass_fix() {
        let dir = temp_dir("ctl5");
        // Direct fails; fake_ttl_split is good, so "with bypass" should succeed.
        let probe = Arc::new(FakeProbe::new(&["fake_ttl_split"]));
        let c = control(&dir, probe.clone(), &["youtube.com"]);
        c.shared.lock().unwrap().config.strategy = autotune::find_preset("fake_ttl_split").unwrap();
        match c.handle(Request::Diagnose { domains: vec!["youtube.com".into()] }) {
            Response::Diagnoses { items } => {
                assert_eq!(items.len(), 1);
                let d = &items[0];
                assert_eq!(d.domain, "youtube.com");
                // A strategy fixes it, so the diagnosis must say local help is possible.
                assert!(d.can_local_help, "expected can_local_help=true, got {:?}", d);
                let json = serde_json::to_string(d).unwrap();
                assert!(json.contains("sni"), "{json}");
            }
            other => panic!("{other:?}"),
        }
        // Diagnostics must have tried the domain with the active strategy and untouched.
        let seen = probe.seen.lock().unwrap().clone();
        assert!(seen.contains(&None));
        assert!(seen.contains(&Some("fake_ttl_split".to_string())));
        // Engine state restored after probing.
        let guard = c.shared.lock().unwrap();
        assert!(guard.engine.trial().is_none());
        assert!(guard.running);
        assert!(guard.busy.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_tail_and_clear() {
        let dir = temp_dir("ctl6");
        let c = control(&dir, Arc::new(FakeProbe::new(&[])), &[]);
        c.shared.lock().unwrap().log.info("hello log");
        match c.handle(Request::TailLog { lines: 5 }) {
            Response::Log { lines } => assert!(lines.iter().any(|l| l.contains("hello log"))),
            other => panic!("{other:?}"),
        }
        match c.handle(Request::ClearLog) {
            Response::Ok => {}
            other => panic!("{other:?}"),
        }
        match c.handle(Request::TailLog { lines: 5 }) {
            Response::Log { lines } => assert!(lines.is_empty()),
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn domain_inputs_are_normalized_and_limited() {
        let dir = temp_dir("ctl7");
        let c = control(&dir, Arc::new(FakeProbe::new(&["fake_ttl_split"])), &[]);
        let _ = HashMap::<String, String>::new();
        let report = match c.handle(Request::Autotune {
            domains: vec![" HTTPS://www.YouTube.com/watch?v=1 ".into(), "x.com:443".into(), "x.com".into(), "a.com".into(), "b.com".into(), "c.com".into()],
            attempts: 99,
        }) {
            Response::Autotune { report } => report,
            other => panic!("{other:?}"),
        };
        // URL input was reduced to its host, duplicates removed, capped at 4
        // and sorted.
        assert_eq!(report.domains, vec!["a.com".to_string(), "b.com".to_string(), "c.com".to_string(), "www.youtube.com".to_string()]);
        assert_eq!(clean_domain_input(" HTTPS://www.YouTube.com/watch?v=1 "), "www.youtube.com");
        assert_eq!(clean_domain_input("x.com:443"), "x.com");
        assert_eq!(clean_domain_input("  www.example.org.  "), "www.example.org");
        assert_eq!(clean_domain_input("not a domain"), "not a domain");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
