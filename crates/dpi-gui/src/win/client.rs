//! Named-pipe client used by the unprivileged GUI to talk to the service.

#![cfg(windows)]

use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use dpi_core::ipc::{self, Request, Response};

use super::ffi::{self, wide, HANDLE};

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
const ERROR_MORE_DATA: u32 = 234;

fn invalid(h: HANDLE) -> bool {
    h == 0 || h == -1
}

struct PipeStream {
    handle: HANDLE,
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut got: u32 = 0;
        let n = buf.len().min(u32::MAX as usize) as u32;
        let ok = unsafe { ffi::ReadFile(self.handle, buf.as_mut_ptr() as *mut c_void, n, &mut got, std::ptr::null_mut()) };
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
        let ok = unsafe { ffi::WriteFile(self.handle, buf.as_ptr() as *const c_void, n, &mut written, std::ptr::null_mut()) };
        if ok == 0 {
            return Err(io::Error::from_raw_os_error(unsafe { ffi::GetLastError() } as i32));
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct PipeClient {
    stream: PipeStream,
}

impl PipeClient {
    /// Connect to the control pipe, retrying while the service starts or all
    /// pipe instances are busy, up to `timeout`.
    pub fn connect(timeout: Duration) -> Result<Self, String> {
        let name = wide(ipc::PIPE_NAME);
        let deadline = Instant::now() + timeout;
        loop {
            let h = unsafe {
                ffi::CreateFileW(name.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, 0, 0)
            };
            if !invalid(h) {
                return Ok(Self { stream: PipeStream { handle: h } });
            }
            let err = unsafe { ffi::GetLastError() };
            if err == ERROR_PIPE_BUSY {
                unsafe {
                    ffi::WaitNamedPipeW(name.as_ptr(), 250);
                }
            } else if err != ERROR_FILE_NOT_FOUND {
                return Err(format!("cannot open control pipe: {}", io::Error::from_raw_os_error(err as i32)));
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "DpiBypass service is not running (pipe error {}). Install/start the service as Administrator.",
                    io::Error::from_raw_os_error(err as i32)
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn call(&mut self, req: &Request) -> Result<Response, String> {
        ipc::write_frame(&mut self.stream, req).map_err(|e| format!("sending request: {e}"))?;
        match ipc::read_frame::<_, Response>(&mut self.stream) {
            Ok(Some(resp)) => Ok(resp),
            Ok(None) => Err("service closed the connection".into()),
            Err(e) => Err(format!("reading response: {e}")),
        }
    }
}

impl Drop for PipeClient {
    fn drop(&mut self) {
        unsafe {
            ffi::CloseHandle(self.stream.handle);
        }
    }
}
