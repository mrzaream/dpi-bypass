//! Windows Service Control Manager integration: service entry point, stop /
//! shutdown handling, and changing our own start type ("Start with Windows").

#![cfg(windows)]

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, OnceLock};

use super::ffi::{wide, HANDLE, LPCWSTR};

pub const SERVICE_NAME: &str = "DpiBypass";
const SERVICE_DISPLAY_NAME: &str = "DpiBypass (DPI bypass engine)";

const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
const SERVICE_START_PENDING: u32 = 2;
const SERVICE_STOP_PENDING: u32 = 3;
const SERVICE_RUNNING: u32 = 4;
const SERVICE_STOPPED: u32 = 1;
const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;

const SERVICE_CONTROL_STOP: u32 = 1;
const SERVICE_CONTROL_INTERROGATE: u32 = 4;
const SERVICE_CONTROL_SHUTDOWN: u32 = 5;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;

const SC_MANAGER_CONNECT: u32 = 0x0001;
const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;
const SERVICE_AUTO_START: u32 = 0x0000_0002;
const SERVICE_DEMAND_START: u32 = 0x0000_0003;

#[repr(C)]
struct ServiceStatus {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
}

type HandlerExFn = unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32;
type ServiceMainFn = unsafe extern "system" fn(u32, *mut *mut u16);

#[repr(C)]
struct ServiceTableEntryW {
    lp_service_name: LPCWSTR,
    lp_service_proc: Option<ServiceMainFn>,
}

#[link(name = "advapi32")]
extern "system" {
    fn RegisterServiceCtrlHandlerExW(lp_service_name: LPCWSTR, lp_handler_proc: HandlerExFn, lp_context: *mut c_void) -> HANDLE;
    fn SetServiceStatus(h_service_status: HANDLE, lp_service_status: *const ServiceStatus) -> i32;
    fn StartServiceCtrlDispatcherW(lp_service_start_table: *const ServiceTableEntryW) -> i32;
    fn OpenSCManagerW(lp_machine_name: LPCWSTR, lp_database_name: LPCWSTR, dw_desired_access: u32) -> HANDLE;
    fn OpenServiceW(h_sc_manager: HANDLE, lp_service_name: LPCWSTR, dw_desired_access: u32) -> HANDLE;
    fn ChangeServiceConfigW(
        h_service: HANDLE,
        dw_service_type: u32,
        dw_start_type: u32,
        dw_error_control: u32,
        lp_binary_path_name: LPCWSTR,
        lp_load_order_group: LPCWSTR,
        lpdw_tag_id: *mut u32,
        lp_dependencies: LPCWSTR,
        lp_service_start_name: LPCWSTR,
        lppassword: LPCWSTR,
        lp_display_name: LPCWSTR,
    ) -> i32;
    fn CloseServiceHandle(h_sc_object: HANDLE) -> i32;
}

static STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);

fn report(state: u32, wait_hint: u32) {
    let h = STATUS_HANDLE.load(Ordering::SeqCst) as HANDLE;
    if h.is_null() {
        return;
    }
    let accepted = if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 };
    let status = ServiceStatus {
        dw_service_type: SERVICE_WIN32_OWN_PROCESS,
        dw_current_state: state,
        dw_controls_accepted: accepted,
        dw_win32_exit_code: 0,
        dw_service_specific_exit_code: 0,
        dw_check_point: if state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING { 1 } else { 0 },
        dw_wait_hint: wait_hint,
    };
    unsafe {
        SetServiceStatus(h, &status);
    }
}

unsafe extern "system" fn ctrl_handler(ctrl: u32, _event_type: u32, _event_data: *mut c_void, _ctx: *mut c_void) -> u32 {
    match ctrl {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(s) = STOP.get() {
                s.store(true, Ordering::SeqCst);
            }
            // Tell the SCM we are shutting down and that everything (closing
            // the WinDivert handle, which releases all queued packets) should
            // take well under 5 seconds.
            report(SERVICE_STOP_PENDING, 5000);
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = wide(SERVICE_NAME);
    let h = RegisterServiceCtrlHandlerExW(name.as_ptr(), ctrl_handler, std::ptr::null_mut());
    if h.is_null() {
        return;
    }
    STATUS_HANDLE.store(h as isize, Ordering::SeqCst);
    report(SERVICE_START_PENDING, 5000);
    report(SERVICE_RUNNING, 0);

    let stop = STOP.get().cloned().unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    // Runs the pipe server and capture loop until `stop` is set, then closes
    // the WinDivert handle so all captured packets are released untouched.
    crate::win::runtime::run_stack(stop, true);

    STATUS_HANDLE.store(0, Ordering::SeqCst);
    report(SERVICE_STOPPED, 0);
}

/// Hand control to the SCM. Blocks until the service stops. Must be called on
/// the process's main thread. Returns Err when not started by the SCM.
pub fn dispatcher_main() -> Result<(), String> {
    STOP.get_or_init(|| Arc::new(AtomicBool::new(false)));
    let name = wide(SERVICE_NAME);
    let table = [
        ServiceTableEntryW { lp_service_name: name.as_ptr(), lp_service_proc: Some(service_main) },
        ServiceTableEntryW { lp_service_name: std::ptr::null(), lp_service_proc: None },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        return Err(format!(
            "StartServiceCtrlDispatcher failed ({}). The `run` command must be started by the Service Control Manager; use `console` to run in a terminal.",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Change our own service start type. Requires the SERVICE_CHANGE_CONFIG
/// right, which the service has as LocalSystem.
pub fn set_start_type(auto: bool) -> Result<(), String> {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(format!("OpenSCManager failed: {}", std::io::Error::last_os_error()));
        }
        let name = wide(SERVICE_NAME);
        let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_CHANGE_CONFIG);
        if svc.is_null() {
            let e = std::io::Error::last_os_error();
            CloseServiceHandle(scm);
            return Err(format!("OpenService failed: {e}"));
        }
        let start = if auto { SERVICE_AUTO_START } else { SERVICE_DEMAND_START };
        let ok = ChangeServiceConfigW(
            svc,
            SERVICE_NO_CHANGE,
            start,
            SERVICE_NO_CHANGE,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        let err = if ok == 0 { Some(std::io::Error::last_os_error()) } else { None };
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        match err {
            Some(e) => Err(format!("ChangeServiceConfig failed: {e}")),
            None => Ok(()),
        }
    }
}

/// Display name used by the installer note.
pub fn display_name() -> &'static str {
    SERVICE_DISPLAY_NAME
}
