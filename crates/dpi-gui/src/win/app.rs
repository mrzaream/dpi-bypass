//! The main window. Plain Win32 controls, a tray icon, and a background
//! worker for the two slow service calls (Auto-tune, Diagnose).

#![cfg(windows)]

use std::cell::RefCell;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use dpi_core::autotune;
use dpi_core::config::Config;
use dpi_core::diagnostics::Diagnosis;
use dpi_core::ipc::{AutotuneReport, Request, Response, StatusInfo};

use crate::ui_model::{
    config_from_form, form_from_config, status_text, strategy_names, strategy_summary, LogFollower, UiForm,
};

use super::client::PipeClient;
use super::ffi::{self, from_wide, int_resource, wide, HWND, LPARAM, LRESULT, WPARAM};

const CLASS_NAME: &str = "DpiBypassGuiWindow";
const WINDOW_TITLE: &str = "DPI Bypass";
const WIN_W: i32 = 520;
const WIN_H: i32 = 660;

// Control ids
const ID_STATUS: i32 = 100;
const ID_STARTSTOP: i32 = 101;
const ID_DIAGNOSE: i32 = 102;
const ID_AUTOTUNE: i32 = 103;
const ID_LBL_INC: i32 = 104;
const ID_INCLUDE: i32 = 105;
const ID_LBL_EXC: i32 = 106;
const ID_EXCLUDE: i32 = 107;
const ID_STRATEGY: i32 = 108;
const ID_SUMMARY: i32 = 109;
const ID_QUIC: i32 = 110;
const ID_DOH: i32 = 111;
const ID_LOGDOM: i32 = 112;
const ID_SWW: i32 = 113;
const ID_APPLY: i32 = 114;
const ID_LBL_LOG: i32 = 115;
const ID_LOG: i32 = 116;
const ID_CLEARLOG: i32 = 117;
const ID_PRIVACY: i32 = 118;

// Tray menu ids
const CMD_SHOW: usize = 201;
const CMD_TOGGLE: usize = 202;
const CMD_EXIT: usize = 203;

const TIMER_POLL: usize = 1;
const BM_GETCHECK: u32 = 0x00F0;
const BM_SETCHECK: u32 = 0x00F1;

enum WorkerMsg {
    Done(&'static str, Result<Response, String>),
}

struct App {
    hwnd: HWND,
    client: Option<PipeClient>,
    connected: bool,
    service_error: Option<String>,
    status: Option<StatusInfo>,
    config: Config,
    log_follower: LogFollower,
    tray_added: bool,
    allow_destroy: bool,
    tx: Sender<WorkerMsg>,
    rx: Receiver<WorkerMsg>,
    worker_running: bool,
    tick_count: u64,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

// ---------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn ctl(hwnd: HWND, class: &str, text: &str, style: u32, id: i32, x: i32, y: i32, w: i32, h: i32) {
    let class_w = wide(class);
    let text_w = wide(text);
    let hinstance = unsafe { ffi::GetModuleHandleW(std::ptr::null()) };
    let font = unsafe { ffi::GetStockObject(ffi::DEFAULT_GUI_FONT) };
    let h = unsafe {
        ffi::CreateWindowExW(
            0,
            class_w.as_ptr(),
            text_w.as_ptr(),
            ffi::WS_CHILD | ffi::WS_VISIBLE | style,
            x,
            y,
            w,
            h,
            hwnd,
            id as isize as ffi::HMENU,
            hinstance,
            std::ptr::null_mut(),
        )
    };
    if h != 0 {
        unsafe {
            ffi::SendMessageW(h, ffi::WM_SETFONT, font as usize, 1);
        }
    }
}

fn build_controls(hwnd: HWND) {
    // Status block
    ctl(hwnd, "STATIC", "Connecting to the DpiBypass service...", 0, ID_STATUS, 12, 10, WIN_W - 34, 72);

    // Main buttons
    ctl(hwnd, "BUTTON", "Start bypass", 0, ID_STARTSTOP, 12, 88, 170, 34);
    ctl(hwnd, "BUTTON", "Diagnose", 0, ID_DIAGNOSE, 190, 88, 100, 34);
    ctl(hwnd, "BUTTON", "Auto-tune", 0, ID_AUTOTUNE, 298, 88, 100, 34);
    ctl(hwnd, "BUTTON", "Apply settings", 0, ID_APPLY, 406, 88, 100, 34);

    // Include / exclude lists
    ctl(hwnd, "STATIC", "Included domains (one per line; empty = every site not excluded)", 0, ID_LBL_INC, 12, 132, 250, 18);
    ctl(hwnd, "STATIC", "Excluded domains (never modified)", 0, ID_LBL_EXC, 268, 132, 238, 18);
    ctl(
        hwnd,
        "EDIT",
        "",
        ffi::ES_MULTILINE | ffi::ES_AUTOVSCROLL | ffi::ES_WANTRETURN | ffi::WS_VSCROLL | ffi::WS_BORDER | ffi::WS_TABSTOP,
        ID_INCLUDE,
        12,
        152,
        250,
        96,
    );
    ctl(
        hwnd,
        "EDIT",
        "",
        ffi::ES_MULTILINE | ffi::ES_AUTOVSCROLL | ffi::ES_WANTRETURN | ffi::WS_VSCROLL | ffi::WS_BORDER | ffi::WS_TABSTOP,
        ID_EXCLUDE,
        268,
        152,
        238,
        96,
    );

    // Strategy combo
    ctl(hwnd, "STATIC", "Strategy profile:", 0, ID_STRATEGY + 1000, 12, 258, 110, 18);
    ctl(
        hwnd,
        "COMBOBOX",
        "",
        ffi::CBS_DROPDOWNLIST | ffi::WS_VSCROLL | ffi::CBS_HASSTRINGS | ffi::WS_TABSTOP,
        ID_STRATEGY,
        124,
        254,
        220,
        200,
    );
    ctl(hwnd, "STATIC", "", 0, ID_SUMMARY, 12, 282, 496, 32);

    // Options
    ctl(hwnd, "BUTTON", "Block QUIC (UDP 443) to force TCP fallback", ffi::BS_AUTOCHECKBOX | ffi::WS_TABSTOP, ID_QUIC, 12, 320, 300, 20);
    ctl(hwnd, "BUTTON", "Use DNS over HTTPS for included domains", ffi::BS_AUTOCHECKBOX | ffi::WS_TABSTOP, ID_DOH, 12, 342, 300, 20);
    ctl(hwnd, "BUTTON", "Log domain names to the local log (off = more private)", ffi::BS_AUTOCHECKBOX | ffi::WS_TABSTOP, ID_LOGDOM, 12, 364, 330, 20);
    ctl(hwnd, "BUTTON", "Start with Windows", ffi::BS_AUTOCHECKBOX | ffi::WS_TABSTOP, ID_SWW, 350, 364, 160, 20);

    // Log
    ctl(hwnd, "STATIC", "Activity log (stays on this PC; never uploaded)", 0, ID_LBL_LOG, 12, 394, 300, 18);
    ctl(hwnd, "BUTTON", "Clear log", 0, ID_CLEARLOG, 410, 388, 96, 24);
    ctl(
        hwnd,
        "EDIT",
        "",
        ffi::ES_MULTILINE | ffi::ES_AUTOVSCROLL | ffi::ES_READONLY | ffi::WS_VSCROLL | ffi::WS_BORDER,
        ID_LOG,
        12,
        414,
        494,
        170,
    );

    // Privacy notice
    ctl(
        hwnd,
        "STATIC",
        "This tool changes how your packets leave your PC so filtering equipment cannot recognise certain connections. It does NOT hide your IP address, encrypt traffic, or make you anonymous.",
        0,
        ID_PRIVACY,
        12,
        594,
        494,
        44,
    );
}

// ---------------------------------------------------------------------------
// Control helpers
// ---------------------------------------------------------------------------

fn get_text(hwnd: HWND, id: i32) -> String {
    let h = unsafe { ffi::GetDlgItem(hwnd, id) };
    if h == 0 {
        return String::new();
    }
    let len = unsafe { ffi::GetWindowTextLengthW(h) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len as usize) + 1];
    let n = unsafe { ffi::GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32) };
    if n <= 0 {
        return String::new();
    }
    buf.truncate(n as usize);
    from_wide(&buf)
}

fn set_text(hwnd: HWND, id: i32, text: &str) {
    let h = unsafe { ffi::GetDlgItem(hwnd, id) };
    if h != 0 {
        let w = wide(text);
        unsafe {
            ffi::SetWindowTextW(h, w.as_ptr());
        }
    }
}

fn get_check(hwnd: HWND, id: i32) -> bool {
    let h = unsafe { ffi::GetDlgItem(hwnd, id) };
    h != 0 && unsafe { ffi::SendMessageW(h, BM_GETCHECK, 0, 0) } == 1
}

fn set_check(hwnd: HWND, id: i32, on: bool) {
    let h = unsafe { ffi::GetDlgItem(hwnd, id) };
    if h != 0 {
        unsafe {
            ffi::SendMessageW(h, BM_SETCHECK, if on { 1 } else { 0 }, 0);
        }
    }
}

fn append_log(hwnd: HWND, text: &str) {
    if text.is_empty() {
        return;
    }
    let h = unsafe { ffi::GetDlgItem(hwnd, ID_LOG) };
    if h == 0 {
        return;
    }
    let w = wide(text);
    // Move the caret to the end, keep the selection empty, then insert.
    unsafe {
        ffi::SendMessageW(h, ffi::EM_SETSEL, usize::MAX, isize::MAX);
        ffi::SendMessageW(h, ffi::EM_REPLACESEL, 0, w.as_ptr() as LPARAM);
        // Bound the box: 64 KiB of log text is plenty.
        let len = ffi::GetWindowTextLengthW(h);
        if len > 60_000 {
            let all = get_text(hwnd, ID_LOG);
            let keep = 40_000usize;
            let start = all.len().saturating_sub(keep);
            let start = (start..all.len()).find(|&i| all.is_char_boundary(i)).unwrap_or(all.len());
            let tail = &all[start..];
            let tail_w = wide(tail);
            ffi::SetWindowTextW(h, tail_w.as_ptr());
            ffi::SendMessageW(h, ffi::EM_SETSEL, usize::MAX, isize::MAX);
        }
        ffi::SendMessageW(h, ffi::EM_SCROLLCARET, 0, 0);
    }
}

fn clear_log_box(hwnd: HWND) {
    let empty = wide("");
    let h = unsafe { ffi::GetDlgItem(hwnd, ID_LOG) };
    if h != 0 {
        unsafe {
            ffi::SetWindowTextW(h, empty.as_ptr());
        }
    }
}

fn message_box(owner: HWND, text: &str, title: &str, flags: u32) {
    let t = wide(text);
    let c = wide(title);
    unsafe {
        ffi::MessageBoxW(owner, t.as_ptr(), c.as_ptr(), flags);
    }
}

// ---------------------------------------------------------------------------
// App logic
// ---------------------------------------------------------------------------

impl App {
    /// Send a quick request on the UI thread, reconnecting if needed.
    fn call(&mut self, req: &Request) -> Result<Response, String> {
        if self.client.is_none() {
            match PipeClient::connect(Duration::from_millis(120)) {
                Ok(c) => {
                    self.client = Some(c);
                    self.connected = true;
                    self.service_error = None;
                }
                Err(e) => {
                    self.connected = false;
                    self.service_error = Some(e.clone());
                    return Err(e);
                }
            }
        }
        let res = self.client.as_mut().unwrap().call(req);
        match res {
            Ok(r) => Ok(r),
            Err(e) => {
                // Drop the connection; the next call reconnects.
                self.client = None;
                self.connected = false;
                self.service_error = Some(e.clone());
                Err(e)
            }
        }
    }

    fn read_form(&self) -> UiForm {
        let presets = autotune::presets();
        let combo = unsafe { ffi::GetDlgItem(self.hwnd, ID_STRATEGY) };
        let sel = if combo != 0 { unsafe { ffi::SendMessageW(combo, ffi::CB_GETCURSEL, 0, 0) } } else { -1 };
        let current = presets.iter().position(|p| p.name == self.config.strategy.name).unwrap_or(0);
        let strategy_index = if sel >= 0 && (sel as usize) < presets.len() { sel as usize } else { current };
        UiForm {
            include_text: get_text(self.hwnd, ID_INCLUDE),
            exclude_text: get_text(self.hwnd, ID_EXCLUDE),
            quic_block: get_check(self.hwnd, ID_QUIC),
            doh_enabled: get_check(self.hwnd, ID_DOH),
            log_domains: get_check(self.hwnd, ID_LOGDOM),
            start_with_windows: get_check(self.hwnd, ID_SWW),
            strategy_index,
        }
    }

    fn fill_form(&self, cfg: &Config) {
        let form = form_from_config(cfg);
        set_text(self.hwnd, ID_INCLUDE, &form.include_text);
        set_text(self.hwnd, ID_EXCLUDE, &form.exclude_text);
        set_check(self.hwnd, ID_QUIC, form.quic_block);
        set_check(self.hwnd, ID_DOH, form.doh_enabled);
        set_check(self.hwnd, ID_LOGDOM, form.log_domains);
        set_check(self.hwnd, ID_SWW, form.start_with_windows);
        let combo = unsafe { ffi::GetDlgItem(self.hwnd, ID_STRATEGY) };
        if combo != 0 {
            unsafe {
                ffi::SendMessageW(combo, ffi::CB_SETCURSEL, form.strategy_index, 0);
            }
        }
        self.update_strategy_summary();
    }

    fn update_strategy_summary(&self) {
        let presets = autotune::presets();
        let combo = unsafe { ffi::GetDlgItem(self.hwnd, ID_STRATEGY) };
        let sel = if combo != 0 { unsafe { ffi::SendMessageW(combo, ffi::CB_GETCURSEL, 0, 0) } } else { 0 };
        let text = if sel >= 0 && (sel as usize) < presets.len() {
            format!("{}: {}", presets[sel as usize].name, strategy_summary(&presets[sel as usize]))
        } else {
            String::new()
        };
        set_text(self.hwnd, ID_SUMMARY, &text);
    }

    fn refresh_config(&mut self) {
        if let Ok(Response::Config { config }) = self.call(&Request::GetConfig) {
            self.config = config;
            self.fill_form(&self.config.clone());
        }
    }

    fn update_status(&mut self) {
        if let Ok(Response::Status { status }) = self.call(&Request::Status) {
            self.status = Some(status);
            self.connected = true;
            self.service_error = None;
        }
        let text = status_text(
            self.status.as_ref().unwrap_or(&StatusInfo {
                running: false,
                active_profile: "-".into(),
                network_id: "-".into(),
                uptime_s: 0,
                stats: Default::default(),
                last_error: None,
                windivert_version: "-".into(),
            }),
            self.connected,
            self.service_error.as_deref(),
        );
        set_text(self.hwnd, ID_STATUS, &text);
        let running = self.status.as_ref().map(|s| s.running).unwrap_or(false);
        set_text(self.hwnd, ID_STARTSTOP, if running { "Stop bypass" } else { "Start bypass" });
        // Disable control buttons while the service is unreachable or busy.
        let enable = if self.connected && !self.worker_running { 1 } else { 0 };
        for id in [ID_STARTSTOP, ID_DIAGNOSE, ID_AUTOTUNE, ID_APPLY] {
            let h = unsafe { ffi::GetDlgItem(self.hwnd, id) };
            if h != 0 {
                unsafe {
                    ffi::EnableWindow(h, enable);
                }
            }
        }
    }

    fn update_log(&mut self) {
        // Poll the log every other tick (about once per second).
        if self.tick_count % 2 != 0 {
            return;
        }
        if let Ok(Response::Log { lines }) = self.call(&Request::TailLog { lines: 200 }) {
            let new_text = self.log_follower.update(&lines);
            append_log(self.hwnd, &new_text);
        }
    }

    fn toggle_running(&mut self) {
        let running = self.status.as_ref().map(|s| s.running).unwrap_or(false);
        let req = if running { Request::Stop } else { Request::Start };
        match self.call(&req) {
            Ok(Response::Status { status }) => {
                self.status = Some(status);
                append_log(self.hwnd, if running { "[gui] bypass stopped — all traffic now passes untouched\r\n" } else { "[gui] bypass started\r\n" });
            }
            Ok(_) => {}
            Err(e) => append_log(self.hwnd, &format!("[gui] cannot reach service: {e}\r\n")),
        }
        self.update_status();
    }

    fn apply_settings(&mut self) {
        let form = self.read_form();
        let new_cfg = config_from_form(&self.config, &form);
        match self.call(&Request::SetConfig { config: new_cfg.clone() }) {
            Ok(Response::Config { config }) => {
                self.config = config;
                append_log(self.hwnd, "[gui] settings applied and saved\r\n");
            }
            Ok(Response::Error { message }) => {
                append_log(self.hwnd, &format!("[gui] settings not saved: {message}\r\n"));
                message_box(self.hwnd, &message, "DPI Bypass", ffi::MB_OK | ffi::MB_ICONWARNING);
            }
            _ => append_log(self.hwnd, "[gui] settings not sent: service unreachable\r\n"),
        }
        self.update_status();
    }

    fn start_worker(&mut self, label: &'static str, domains: Vec<String>, kind: WorkerKind) {
        if self.worker_running {
            return;
        }
        if domains.is_empty() {
            message_box(
                self.hwnd,
                "Add at least one domain to the Included domains list first. Diagnose and Auto-tune test those domains.",
                "DPI Bypass",
                ffi::MB_OK | ffi::MB_ICONINFORMATION,
            );
            return;
        }
        self.worker_running = true;
        let tx = self.tx.clone();
        append_log(self.hwnd, &format!("[gui] {label} started for: {}\r\n", domains.join(", ")));
        std::thread::spawn(move || {
            let req = match kind {
                WorkerKind::Autotune => Request::Autotune { domains, attempts: 2 },
                WorkerKind::Diagnose => Request::Diagnose { domains },
            };
            let result = PipeClient::connect(Duration::from_secs(3)).and_then(|mut c| c.call(&req));
            let _ = tx.send(WorkerMsg::Done(label, result));
        });
        self.update_status();
    }

    fn poll_worker(&mut self) {
        while let Ok(WorkerMsg::Done(label, result)) = self.rx.try_recv() {
            self.worker_running = false;
            match result {
                Ok(Response::Autotune { report }) => self.show_autotune(label, &report),
                Ok(Response::Diagnoses { items }) => self.show_diagnoses(label, &items),
                Ok(Response::Error { message }) => {
                    append_log(self.hwnd, &format!("[gui] {label} failed: {message}\r\n"));
                    message_box(self.hwnd, &message, &format!("DPI Bypass — {label}"), ffi::MB_OK | ffi::MB_ICONWARNING);
                }
                Ok(_) => {}
                Err(e) => {
                    append_log(self.hwnd, &format!("[gui] {label} failed: {e}\r\n"));
                    message_box(self.hwnd, &e, &format!("DPI Bypass — {label}"), ffi::MB_OK | ffi::MB_ICONERROR);
                }
            }
            // The service may have changed the config (Auto-tune stores a profile).
            self.refresh_config();
            self.update_status();
        }
    }

    fn show_autotune(&mut self, label: &str, report: &AutotuneReport) {
        let mut text = report.message.clone();
        text.push_str("\r\n\r\nRanked strategies (success rate, average latency of successful probes):\r\n");
        for r in report.trials.iter().take(6) {
            text.push_str(&format!(
                "  {:<26} {}/{}  {:.0}%  median {} ms\r\n",
                r.strategy,
                r.successes,
                r.attempts,
                r.success_rate * 100.0,
                r.median_latency_ms.map(|v| v.to_string()).unwrap_or_else(|| "-".into())
            ));
        }
        append_log(self.hwnd, &format!("[gui] ---- {label} result ----\r\n{text}\r\n"));
        message_box(self.hwnd, text.trim_end(), &format!("DPI Bypass — {label}"), ffi::MB_OK | ffi::MB_ICONINFORMATION);
    }

    fn show_diagnoses(&mut self, label: &str, items: &[Diagnosis]) {
        let mut text = String::new();
        for d in items {
            text.push_str(&format!("{}: {}\r\n", d.domain, d.summary));
            text.push_str(&format!("Can local packet handling help? {}\r\n", if d.can_local_help { "Yes" } else { "No" }));
            if !d.recommendation.trim().is_empty() {
                text.push_str(&format!("{}\r\n", d.recommendation));
            }
            for f in &d.findings {
                let s = format!("{f:?}");
                if let Some(rest) = s.strip_prefix("Finding::") {
                    text.push_str(&format!("  - {}\r\n", rest.split(['(', '{']).next().unwrap_or(rest)));
                }
            }
            text.push_str("----\r\n");
        }
        append_log(self.hwnd, &format!("[gui] ---- {label} result ----\r\n{text}\r\n"));
        message_box(self.hwnd, text.trim_end(), &format!("DPI Bypass — {label}"), ffi::MB_OK | ffi::MB_ICONINFORMATION);
    }

    fn update_tray_tip(&self) {
        if !self.tray_added {
            return;
        }
        let tip = match &self.status {
            Some(s) if self.connected => format!(
                "DPI Bypass: {} — {}",
                if s.running { "ON" } else { "OFF" },
                s.active_profile
            ),
            _ => "DPI Bypass: service not connected".to_string(),
        };
        let mut nid = ffi::NOTIFYICONDATAW::new(self.hwnd, 1);
        nid.uFlags = ffi::NIF_TIP;
        nid.set_tip(&tip);
        unsafe {
            ffi::Shell_NotifyIconW(ffi::NIM_MODIFY, &nid);
        }
    }

    fn add_tray_icon(&mut self) {
        let mut nid = ffi::NOTIFYICONDATAW::new(self.hwnd, 1);
        nid.uFlags = ffi::NIF_MESSAGE | ffi::NIF_ICON | ffi::NIF_TIP;
        nid.uCallbackMessage = ffi::WM_TRAY;
        nid.hIcon = unsafe { ffi::LoadIconW(0, int_resource(ffi::IDI_APPLICATION)) };
        nid.set_tip("DPI Bypass");
        let ok = unsafe { ffi::Shell_NotifyIconW(ffi::NIM_ADD, &nid) };
        self.tray_added = ok != 0;
    }

    fn remove_tray_icon(&mut self) {
        if self.tray_added {
            let nid = ffi::NOTIFYICONDATAW::new(self.hwnd, 1);
            unsafe {
                ffi::Shell_NotifyIconW(ffi::NIM_DELETE, &nid);
            }
            self.tray_added = false;
        }
    }

    fn show_window(&self) {
        unsafe {
            if ffi::IsIconic(self.hwnd) != 0 {
                ffi::ShowWindow(self.hwnd, ffi::SW_RESTORE);
            } else {
                ffi::ShowWindow(self.hwnd, ffi::SW_SHOW);
            }
            ffi::SetForegroundWindow(self.hwnd);
        }
    }

    fn tray_command(&mut self, cmd: usize) {
        match cmd {
            CMD_SHOW => self.show_window(),
            CMD_TOGGLE => {
                self.update_status();
                self.toggle_running();
            }
            CMD_EXIT => {
                self.allow_destroy = true;
                unsafe {
                    ffi::DestroyWindow(self.hwnd);
                }
            }
            _ => {}
        }
    }

    fn run_worker_tick(&mut self) {
        self.tick_count += 1;
        self.update_status();
        self.update_log();
        self.poll_worker();
        self.update_tray_tip();
    }
}

enum WorkerKind {
    Autotune,
    Diagnose,
}

// ---------------------------------------------------------------------------
// Window procedure
// ---------------------------------------------------------------------------

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        ffi::WM_CREATE => {
            APP.with(|cell| {
                if let Some(app) = cell.borrow_mut().as_mut() {
                    app.hwnd = hwnd;
                    build_controls(hwnd);
                    let combo = ffi::GetDlgItem(hwnd, ID_STRATEGY);
                    for name in strategy_names() {
                        let w = wide(&name);
                        ffi::SendMessageW(combo, ffi::CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
                    }
                    app.fill_form(&app.config.clone());
                    app.update_status();
                    app.add_tray_icon();
                    ffi::SetTimer(hwnd, TIMER_POLL, 500, std::ptr::null());
                    app.refresh_config();
                    app.update_status();
                }
            });
            0
        }
        ffi::WM_TIMER => {
            if wparam == TIMER_POLL {
                APP.with(|cell| {
                    if let Some(app) = cell.borrow_mut().as_mut() {
                        app.run_worker_tick();
                    }
                });
            }
            0
        }
        ffi::WM_COMMAND => {
            let id = (wparam & 0xFFFF) as i32;
            let code = ((wparam >> 16) & 0xFFFF) as i32;
            APP.with(|cell| {
                if let Some(app) = cell.borrow_mut().as_mut() {
                    match id {
                        ID_STARTSTOP => app.toggle_running(),
                        ID_APPLY => app.apply_settings(),
                        ID_STRATEGY => {
                            if code == 1 {
                                app.update_strategy_summary();
                            }
                        }
                        ID_DIAGNOSE => {
                            let domains = crate::ui_model::lines_to_domains(&get_text(hwnd, ID_INCLUDE));
                            app.start_worker("Diagnose", domains, WorkerKind::Diagnose);
                        }
                        ID_AUTOTUNE => {
                            let domains = crate::ui_model::lines_to_domains(&get_text(hwnd, ID_INCLUDE));
                            app.start_worker("Auto-tune", domains, WorkerKind::Autotune);
                        }
                        ID_CLEARLOG => {
                            let _ = app.call(&Request::ClearLog);
                            app.log_follower = LogFollower::new();
                            clear_log_box(hwnd);
                        }
                        _ => {}
                    }
                }
            });
            0
        }
        ffi::WM_TRAY => {
            let ev = (lparam as u32) & 0xFFFF;
            match ev {
                ffi::WM_LBUTTONUP | ffi::WM_LBUTTONDBLCLK => {
                    APP.with(|cell| {
                        if let Some(app) = cell.borrow().as_ref() {
                            app.show_window();
                        }
                    });
                }
                ffi::WM_RBUTTONUP => {
                    let menu = ffi::CreatePopupMenu();
                    let running = APP.with(|cell| cell.borrow().as_ref().and_then(|a| a.status.as_ref().map(|s| s.running)).unwrap_or(false));
                    let show = wide("Show window");
                    let toggle = wide(if running { "Stop bypass" } else { "Start bypass" });
                    let exit = wide("Exit");
                    ffi::AppendMenuW(menu, ffi::MF_STRING, CMD_SHOW, show.as_ptr());
                    ffi::AppendMenuW(menu, ffi::MF_STRING, CMD_TOGGLE, toggle.as_ptr());
                    ffi::AppendMenuW(menu, ffi::MF_SEPARATOR, 0, std::ptr::null());
                    ffi::AppendMenuW(menu, ffi::MF_STRING, CMD_EXIT, exit.as_ptr());
                    let mut pt = ffi::POINT::default();
                    ffi::GetCursorPos(&mut pt);
                    // Required so the menu closes when the user clicks elsewhere.
                    ffi::SetForegroundWindow(hwnd);
                    let cmd = ffi::TrackPopupMenu(
                        menu,
                        ffi::TPM_RIGHTBUTTON | ffi::TPM_RETURNCMD | ffi::TPM_NONOTIFY,
                        pt.x,
                        pt.y,
                        0,
                        hwnd,
                        std::ptr::null(),
                    );
                    ffi::DestroyMenu(menu);
                    let cmd = cmd as usize;
                    APP.with(|cell| {
                        if let Some(app) = cell.borrow_mut().as_mut() {
                            app.tray_command(cmd);
                        }
                    });
                }
                _ => {}
            }
            0
        }
        ffi::WM_CLOSE => {
            // Closing the window hides it to the tray; the bypass keeps
            // running in the service. Exit from the tray menu.
            let allow = APP.with(|cell| cell.borrow().as_ref().map(|a| a.allow_destroy).unwrap_or(false));
            if allow {
                ffi::DestroyWindow(hwnd);
            } else {
                ffi::ShowWindow(hwnd, ffi::SW_HIDE);
            }
            0
        }
        ffi::WM_DESTROY => {
            APP.with(|cell| {
                if let Some(app) = cell.borrow_mut().as_mut() {
                    app.remove_tray_icon();
                }
            });
            ffi::KillTimer(hwnd, TIMER_POLL);
            ffi::PostQuitMessage(0);
            0
        }
        _ => ffi::DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Create the window and run the message loop. Blocks until the user exits.
pub fn run() -> i32 {
    unsafe {
        let hinstance = ffi::GetModuleHandleW(std::ptr::null());
        let class_w = wide(CLASS_NAME);
        let wc = ffi::WNDCLASSEXW {
            lpfnWndProc: Some(wndproc),
            hInstance: hinstance,
            hIcon: ffi::LoadIconW(0, int_resource(ffi::IDI_APPLICATION)),
            hCursor: ffi::LoadCursorW(0, int_resource(ffi::IDC_ARROW)),
            hbrBackground: (ffi::COLOR_BTNFACE + 1) as ffi::HBRUSH,
            lpszClassName: class_w.as_ptr(),
            ..ffi::WNDCLASSEXW::default()
        };
        if ffi::RegisterClassExW(&wc) == 0 {
            message_box(0, "Could not register the window class.", "DPI Bypass", ffi::MB_OK | ffi::MB_ICONERROR);
            return 1;
        }

        // Read the initial config before the window exists so the controls are
        // filled correctly on WM_CREATE. If the service is unreachable we show
        // defaults and keep retrying from the timer.
        let mut initial_cfg = Config::default();
        if let Ok(mut c) = PipeClient::connect(Duration::from_millis(300)) {
            if let Ok(Response::Config { config }) = c.call(&Request::GetConfig) {
                initial_cfg = config;
            }
        }
        let (tx, rx) = mpsc::channel::<WorkerMsg>();
        APP.with(|cell| {
            *cell.borrow_mut() = Some(App {
                hwnd: 0,
                client: None,
                connected: false,
                service_error: None,
                status: None,
                config: initial_cfg,
                log_follower: LogFollower::new(),
                tray_added: false,
                allow_destroy: false,
                tx,
                rx,
                worker_running: false,
                tick_count: 0,
            });
        });

        // Initial connection for status/log polls.
        if let Ok(c) = PipeClient::connect(Duration::from_millis(300)) {
            APP.with(|cell| {
                if let Some(app) = cell.borrow_mut().as_mut() {
                    app.client = Some(c);
                    app.connected = true;
                }
            });
        }

        let title = wide(WINDOW_TITLE);
        let hwnd = ffi::CreateWindowExW(
            ffi::WS_EX_CLIENTEDGE,
            class_w.as_ptr(),
            title.as_ptr(),
            ffi::WS_CAPTION | ffi::WS_SYSMENU | ffi::WS_MINIMIZEBOX | ffi::WS_CLIPCHILDREN,
            100,
            100,
            WIN_W + 16,
            WIN_H + 39,
            0,
            0,
            hinstance,
            std::ptr::null_mut(),
        );
        if hwnd == 0 {
            message_box(0, "Could not create the main window.", "DPI Bypass", ffi::MB_OK | ffi::MB_ICONERROR);
            return 1;
        }
        // Make sure the state knows its window even before the first message.
        APP.with(|cell| {
            if let Some(app) = cell.borrow_mut().as_mut() {
                app.hwnd = hwnd;
            }
        });
        ffi::ShowWindow(hwnd, ffi::SW_SHOW);
        ffi::UpdateWindow(hwnd);

        let mut msg = ffi::MSG {
            hwnd: 0,
            message: 0,
            wParam: 0,
            lParam: 0,
            time: 0,
            pt: ffi::POINT::default(),
            lPrivate: 0,
        };
        loop {
            let r = ffi::GetMessageW(&mut msg, 0, 0, 0);
            if r == 0 || r == -1 {
                break;
            }
            ffi::TranslateMessage(&msg);
            ffi::DispatchMessageW(&msg);
        }
        // Drop the app state (closes the pipe connection) after the loop.
        APP.with(|cell| {
            *cell.borrow_mut() = None;
        });
        0
    }
}
