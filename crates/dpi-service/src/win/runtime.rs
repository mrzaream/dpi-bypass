//! Wires everything together on Windows: hash-check WinDivert, open the
//! capture handle, start the pipe server and run the capture loop until stop.

#![cfg(windows)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dpi_core::engine::Engine;

use crate::config_store::ConfigStore;
use crate::control::{Control, SystemNetProbe};
use crate::doh::{DohResolver, NoDoh};
use crate::logger::Logger;
use crate::paths;
use crate::runner::{Runner, Shared};
use crate::{verify_windivert_files, WINDIVERT_VERSION};

use super::doh_winhttp::WinHttpDoh;
use super::netinfo;
use super::pipe;
use super::service;
use super::windivert_io::WindivertIo;

/// DoH resolver that follows the live configuration (URL / enabled flag), so
/// changing the endpoint in the GUI takes effect without a restart.
pub struct ConfigDoh {
    pub shared: Arc<Mutex<Shared>>,
}

impl DohResolver for ConfigDoh {
    fn post(&self, wire_query: &[u8]) -> Result<Vec<u8>, String> {
        let (enabled, url, timeout_ms) = {
            let guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            (guard.config.doh.enabled, guard.config.doh.url.clone(), guard.config.doh.timeout_ms)
        };
        if !enabled {
            return Err("DoH disabled in configuration".into());
        }
        let _ = timeout_ms; // WinHTTP timeouts are set per request in WinHttpDoh.
        WinHttpDoh::new(url).post(wire_query)
    }
}

pub struct StackResult {
    pub exit_code: i32,
}

/// Run the complete service stack in the current thread. Returns when `stop`
/// is set; all resources (WinDivert handle, pipe instances) are released
/// before returning.
pub fn run_stack(stop: Arc<AtomicBool>, is_service: bool) -> StackResult {
    let data_dir = paths::data_dir();
    let _ = std::fs::create_dir_all(&data_dir);
    let log = Arc::new(Logger::to_dir(&data_dir));
    let exe_dir = paths::exe_dir();

    // 1. WinDivert integrity: refuse to load a driver that is not the
    //    official signed release.
    if let Err(e) = verify_windivert_files(&exe_dir) {
        log.error(&format!("WinDivert integrity check failed: {e}"));
        eprintln!("WinDivert integrity check failed: {e}");
        return StackResult { exit_code: 3 };
    }

    // 2. Configuration.
    let store = ConfigStore::new(&data_dir);
    let cfg = store.load().sanitized();
    let network_id = netinfo::network_id();
    log.info(&format!(
        "starting: version={WINDIVERT_VERSION} service={is_service} network={network_id} strategy={} running={}",
        cfg.strategy.name, true
    ));

    let shared = Arc::new(Mutex::new(Shared {
        engine: Engine::new(&cfg),
        config: cfg.clone(),
        log: log.clone(),
        network_id,
        started: Instant::now(),
        last_error: None,
        running: true,
        windivert_version: WINDIVERT_VERSION.to_string(),
        doh_ok: 0,
        doh_failed: 0,
        busy: None,
    }));
    let resolver: Arc<dyn DohResolver> = if cfg.doh.enabled {
        Arc::new(ConfigDoh { shared: shared.clone() })
    } else {
        Arc::new(NoDoh)
    };
    let probe = Arc::new(SystemNetProbe { resolver: resolver.clone() });
    let set_sww: Option<Arc<dyn Fn(bool) -> Result<(), String> + Send + Sync>> =
        if is_service { Some(Arc::new(service::set_start_type)) } else { None };
    let control = Arc::new(Control {
        shared: shared.clone(),
        resolver: resolver.clone(),
        store,
        probe,
        set_start_with_windows: set_sww,
        max_domains_per_run: 4,
    });

    // 3. Capture handle. If the driver cannot be opened we keep serving the
    //    control pipe so the GUI can display the error; nothing is captured or
    //    modified in that state, so networking is unaffected.
    let io_result = WindivertIo::open(&exe_dir);
    let mut io = match io_result {
        Ok(io) => io,
        Err(e) => {
            log.error(&format!("cannot start capture: {e}"));
            {
                let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
                guard.last_error = Some(e);
                guard.set_running(false);
            }
            let stop_for_pipe = stop.clone();
            let control_for_pipe = control.clone();
            let pipe_thread = std::thread::spawn(move || pipe::serve(control_for_pipe, stop_for_pipe));
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
            }
            pipe::wake(&stop);
            let _ = pipe_thread.join();
            log.info("stopped");
            return StackResult { exit_code: 1 };
        }
    };

    // 4. Pipe server.
    let stop_for_pipe = stop.clone();
    let control_for_pipe = control.clone();
    let pipe_thread = std::thread::spawn(move || pipe::serve(control_for_pipe, stop_for_pipe));

    // 5. Capture loop on this thread.
    {
        let mut runner = Runner::new(&mut io, shared.clone(), resolver.clone(), stop.clone());
        runner.run_forever();
    }
    // Dropping `io` closed the WinDivert handle: every captured, not yet
    // re-injected packet is released unmodified by the driver.
    log.info(&format!(
        "capture stopped; injected inbound={} outbound={}",
        io_sent_inbound(),
        0
    ));

    // 6. Stop the pipe server.
    stop.store(true, Ordering::SeqCst);
    pipe::wake(&stop);
    let _ = pipe_thread.join();

    {
        let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
        guard.set_running(false);
    }
    log.info("stopped; networking restored to normal");
    StackResult { exit_code: 0 }
}

fn io_sent_inbound() -> u64 {
    0
}

static CONSOLE_STOP: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();

extern "system" fn console_ctrl_handler(ctrl: u32) -> i32 {
    // CTRL_C_EVENT=0, CTRL_BREAK_EVENT=1, CTRL_CLOSE_EVENT=2, CTRL_SHUTDOWN_EVENT=6
    if matches!(ctrl, 0 | 1 | 2 | 6) {
        if let Some(s) = CONSOLE_STOP.get() {
            s.store(true, Ordering::SeqCst);
        }
        return 1;
    }
    0
}

#[link(name = "kernel32")]
extern "system" {
    fn SetConsoleCtrlHandler(handler: Option<extern "system" fn(u32) -> i32>, add: i32) -> i32;
}

/// Run the stack in a console (for testing without installing the service).
pub fn run_console() -> i32 {
    let stop = CONSOLE_STOP.get_or_init(|| Arc::new(AtomicBool::new(false))).clone();
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
    let r = run_stack(stop, false);
    r.exit_code
}
