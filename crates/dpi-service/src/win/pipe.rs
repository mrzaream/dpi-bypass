//! Access-controlled named pipe: server (in the service) and client (in the
//! unprivileged GUI). The pipe DACL (dpi_core::ipc::PIPE_SDDL) gives SYSTEM
//! and Administrators full control and interactive users read/write; remote
//! clients are rejected.

#![cfg(windows)]

use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dpi_core::ipc::{Request, Response};

use super::ffi::{self, wide, HANDLE, LPCWSTR};
use crate::control::Control;

const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const SDDL_REVISION_1: u32 = 1;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
const ERROR_MORE_DATA: u32 = 234;

/// Largest request the server will accept from a client (256 KiB).
const MAX_REQUEST_FRAME: usize = 256 * 1024;
/// Concurrent pipe instances / clients.
pub const MAX_CLIENTS: usize = 8;

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_sd: LPCWSTR,
        sd_revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateNamedPipeW(
        pipe_name: LPCWSTR,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_buffer_size: u32,
        in_buffer_size: u32,
        default_time_out: u32,
        security_attributes: *const SecurityAttributes,
    ) -> HANDLE;
    fn ConnectNamedPipe(handle: HANDLE, overlapped: *mut c_void) -> i32;
    fn DisconnectNamedPipe(handle: HANDLE) -> i32;
    fn FlushFileBuffers(handle: HANDLE) -> i32;
    fn ReadFile(handle: HANDLE, buffer: *mut c_void, to_read: u32, read: *mut u32, overlapped: *mut c_void) -> i32;
    fn WriteFile(handle: HANDLE, buffer: *const c_void, to_write: u32, written: *mut u32, overlapped: *mut c_void) -> i32;
    fn CreateFileW(
        name: LPCWSTR,
        access: u32,
        share_mode: u32,
        security_attributes: *const c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: HANDLE,
    ) -> HANDLE;
    fn WaitNamedPipeW(name: LPCWSTR, time_out: u32) -> i32;
}

fn is_invalid(h: HANDLE) -> bool {
    h.is_null() || h as isize == -1
}

/// Blocking byte stream over one end of the pipe.
struct PipeStream {
    handle: HANDLE,
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut got: u32 = 0;
        let n = buf.len().min(u32::MAX as usize) as u32;
        let ok = unsafe { ReadFile(self.handle, buf.as_mut_ptr() as *mut c_void, n, &mut got, std::ptr::null_mut()) };
        if ok == 0 {
            let err = unsafe { ffi::GetLastError() };
            if err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED {
                return Ok(0);
            }
            if err == ERROR_MORE_DATA {
                return Ok(got as usize);
            }
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        Ok(got as usize)
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut written: u32 = 0;
        let n = buf.len().min(u32::MAX as usize) as u32;
        let ok = unsafe { WriteFile(self.handle, buf.as_ptr() as *const c_void, n, &mut written, std::ptr::null_mut()) };
        if ok == 0 {
            let err = unsafe { ffi::GetLastError() };
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        unsafe { FlushFileBuffers(self.handle) };
        Ok(())
    }
}

impl Drop for PipeStream {
    fn drop(&mut self) {
        unsafe {
            ffi::CloseHandle(self.handle);
        }
    }
}

// ---------------------------------------------------------------------------
// Client (GUI side)
// ---------------------------------------------------------------------------

pub struct PipeClient {
    stream: PipeStream,
}

impl PipeClient {
    /// Connect to the control pipe, retrying while the service is starting or
    /// all instances are busy, up to `timeout`.
    pub fn connect(name: &str, timeout: Duration) -> Result<Self, String> {
        let wname = wide(name);
        let deadline = Instant::now() + timeout;
        loop {
            let h = unsafe { CreateFileW(wname.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
            if !is_invalid(h) {
                return Ok(Self { stream: PipeStream { handle: h } });
            }
            let err = unsafe { ffi::GetLastError() };
            if err == ERROR_PIPE_BUSY {
                unsafe { WaitNamedPipeW(wname.as_ptr(), 200) };
            } else if err != ERROR_FILE_NOT_FOUND {
                return Err(format!("cannot open {name}: {}", io::Error::from_raw_os_error(err as i32)));
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "service is not reachable on {name} ({}). Is the DpiBypass service running?",
                    io::Error::from_raw_os_error(err as i32)
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Send one request and wait for its response.
    pub fn call(&mut self, req: &Request) -> Result<Response, String> {
        dpi_core::ipc::write_frame(&mut self.stream, req).map_err(|e| format!("send: {e}"))?;
        match dpi_core::ipc::read_frame::<_, Response>(&mut self.stream) {
            Ok(Some(resp)) => Ok(resp),
            Ok(None) => Err("service closed the connection".into()),
            Err(e) => Err(format!("receive: {e}")),
        }
    }
}

// ---------------------------------------------------------------------------
// Server (service side)
// ---------------------------------------------------------------------------

struct PipeInstance {
    stream: PipeStream,
}

impl PipeInstance {
    fn create(name: &str, sa: &SecurityAttributes) -> Result<Self, String> {
        let wname = wide(name);
        let h = unsafe {
            CreateNamedPipeW(
                wname.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                MAX_CLIENTS as u32,
                64 * 1024,
                64 * 1024,
                0,
                sa,
            )
        };
        if is_invalid(h) {
            return Err(format!("CreateNamedPipeW failed: {}", io::Error::from_raw_os_error(unsafe { ffi::GetLastError() } as i32)));
        }
        Ok(Self { stream: PipeStream { handle: h } })
    }

    fn wait_for_client(&self) -> Result<(), String> {
        let ok = unsafe { ConnectNamedPipe(self.stream.handle, std::ptr::null_mut()) };
        if ok != 0 {
            return Ok(());
        }
        let err = unsafe { ffi::GetLastError() };
        if err == ERROR_PIPE_CONNECTED {
            Ok(())
        } else {
            Err(format!("ConnectNamedPipe: {}", io::Error::from_raw_os_error(err as i32)))
        }
    }
}

/// Read one request. The length prefix is checked against `max` before any
/// allocation, so a hostile local client cannot make the service allocate
/// more than `max` bytes.
fn read_request(stream: &mut PipeStream) -> io::Result<Option<Request>> {
    let mut len_buf = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match stream.read(&mut len_buf[got..]) {
            Ok(0) => {
                if got == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated frame"));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_REQUEST_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "request too large"));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    let req: Request = serde_json::from_slice(&payload).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(req))
}

fn serve_client(mut stream: PipeStream, control: &Control) {
    loop {
        match read_request(&mut stream) {
            Ok(Some(req)) => {
                let resp = control.handle(req);
                if dpi_core::ipc::write_frame(&mut stream, &resp).is_err() {
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }
    let _ = stream.flush();
    unsafe {
        DisconnectNamedPipe(stream.handle);
    }
    // `stream` drops here, closing the handle.
}

/// Run the pipe server: `MAX_CLIENTS` acceptor loops, each owning one pipe
/// instance at a time. Blocks until `stop` is observed; callers wake it by
/// connecting once after setting `stop` (the service does this on shutdown).
pub fn serve(control: Arc<Control>, stop: Arc<AtomicBool>) {
    // Build the DACL from the SDDL in dpi-core.
    let sddl = wide(dpi_core::ipc::PIPE_SDDL);
    let mut sd: *mut c_void = std::ptr::null_mut();
    let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) };
    if ok == 0 || sd.is_null() {
        control.shared.lock().unwrap_or_else(|e| e.into_inner()).log.error("cannot build pipe security descriptor; refusing to serve");
        return;
    }
    // SD and the SA must not move while pipe instances are created.
    let sa = Box::new(SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: sd,
        b_inherit_handle: 0,
    });
    let sa_ptr = &*sa as *const SecurityAttributes;

    let mut threads = Vec::new();
    for _ in 0..MAX_CLIENTS {
        let control = control.clone();
        let stop = stop.clone();
        let name = dpi_core::ipc::PIPE_NAME.to_string();
        // SAFETY: `sa` lives until all threads join below.
        let sa_addr = sa_ptr as usize;
        let t = std::thread::spawn(move || loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let sa_ref = unsafe { &*(sa_addr as *const SecurityAttributes) };
            let instance = match PipeInstance::create(&name, sa_ref) {
                Ok(i) => i,
                Err(e) => {
                    control.shared.lock().unwrap_or_else(|e| e.into_inner()).log.error(&e);
                    std::thread::sleep(Duration::from_millis(250));
                    continue;
                }
            };
            if instance.wait_for_client().is_err() {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            if stop.load(Ordering::Relaxed) {
                // Wake-up connection during shutdown: serve it normally (it
                // may be a final Status call) then check stop again.
            }
            serve_client(instance.stream, &control);
        });
        threads.push(t);
    }
    for t in threads {
        let _ = t.join();
    }
    drop(sa);
    unsafe {
        ffi::LocalFree(sd);
    }
}

/// Wake the accept loops after `stop` is set: one connection per acceptor.
pub fn wake(stop: &AtomicBool) {
    stop.store(true, Ordering::SeqCst);
    // Each acceptor is blocked in ConnectNamedPipe; one connection releases
    // one acceptor, which then sees `stop` and exits. Once every acceptor has
    // exited, connecting fails with FILE_NOT_FOUND and we stop.
    for _ in 0..(MAX_CLIENTS * 2) {
        match PipeClient::connect(dpi_core::ipc::PIPE_NAME, Duration::from_millis(150)) {
            Ok(c) => {
                drop(c);
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
}
