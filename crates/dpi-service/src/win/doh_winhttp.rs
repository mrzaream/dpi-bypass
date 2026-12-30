//! Real DoH transport on Windows via WinHTTP (linked from winhttp.dll).

#![cfg(windows)]

use std::ffi::c_void;

use super::ffi::{wide, winhttp as w};
use crate::doh::DohResolver;

pub struct WinHttpDoh {
    url: String,
}

impl WinHttpDoh {
    pub fn new(url: String) -> Self {
        Self { url }
    }

    fn post_inner(&self, wire_query: &[u8]) -> Result<Vec<u8>, String> {
        let (host, _port, _path) = crate::doh::https_parts(&self.url).ok_or_else(|| "invalid DoH URL".to_string())?;
        let session = unsafe { (w::WinHttpOpen)(w::AGENT_W(), w::ACCESS_TYPE_AUTOMATIC_PROXY, std::ptr::null(), std::ptr::null(), 0) };
        if session.is_null() {
            return Err(format!("WinHttpOpen failed: {}", std::io::Error::last_os_error()));
        }
        let result = (|| -> Result<Vec<u8>, String> {
            // 10 s connect, 10 s send, 10 s receive.
            unsafe {
                w::WinHttpSetTimeouts(session, 10_000, 10_000, 10_000, 10_000);
            }
            let wurl = wide(&self.url);
            let whost = wide(&host);
            let connect = unsafe { (w::WinHttpConnect)(session, wide_ptr(&whost), 443, 0) };
            if connect.is_null() {
                return Err(format!("WinHttpConnect failed: {}", std::io::Error::last_os_error()));
            }
            let verb = wide("POST");
            let path = wide("/dns-query");
            let accept = wide("application/dns-message");
            // WinHttpOpenRequest wants a NULL-terminated array of pointers.
            // A NULL entry (end of list) makes WinHTTP send "*/*".
            let accept_ptrs: [*const u16; 2] = [accept.as_ptr(), std::ptr::null()];
            let content_type = wide("application/dns-message");
            let headers = wide("Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n");
            let request = unsafe {
                (w::WinHttpOpenRequest)(
                    connect,
                    verb.as_ptr(),
                    path.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    accept_ptrs.as_ptr(),
                    w::FLAG_SECURE,
                )
            };
            if request.is_null() {
                unsafe { (w::WinHttpCloseHandle)(connect) };
                return Err(format!("WinHttpOpenRequest failed: {}", std::io::Error::last_os_error()));
            }
            let mut body = wire_query.to_vec();
            let sent = unsafe {
                (w::WinHttpSendRequest)(
                    request,
                    headers.as_ptr(),
                    (-1i32) as u32, // -1L: length computed from string
                    body.as_mut_ptr() as *mut c_void,
                    body.len() as u32,
                    body.len() as u32,
                    0,
                )
            };
            let mut status: u32 = 0;
            let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
            let mut out = Vec::new();
            if sent != 0 && unsafe { (w::WinHttpReceiveResponse)(request, std::ptr::null_mut()) } != 0 {
                unsafe {
                    (w::WinHttpQueryHeaders)(
                        request,
                        w::QUERY_STATUS,
                        std::ptr::null(),
                        &mut status as *mut u32 as *mut c_void,
                        &mut status_len,
                        std::ptr::null_mut(),
                    );
                }
                if status == 200 {
                    loop {
                        let mut avail: u32 = 0;
                        if unsafe { (w::WinHttpQueryDataAvailable)(request, &mut avail) } == 0 || avail == 0 {
                            break;
                        }
                        let mut chunk = vec![0u8; avail.min(65536) as usize];
                        let mut read: u32 = 0;
                        if unsafe { (w::WinHttpReadData)(request, chunk.as_mut_ptr() as *mut c_void, chunk.len() as u32, &mut read) } == 0 || read == 0 {
                            break;
                        }
                        chunk.truncate(read as usize);
                        out.extend_from_slice(&chunk);
                        if out.len() > 4096 {
                            break; // A DNS answer fits in one datagram; cap memory.
                        }
                    }
                }
            }
            unsafe {
                (w::WinHttpCloseHandle)(request);
                (w::WinHttpCloseHandle)(connect);
            }
            let _ = (content_type, wurl);
            if status != 200 {
                return Err(format!("DoH server returned HTTP {status}"));
            }
            Ok(out)
        })();
        unsafe { (w::WinHttpCloseHandle)(session) };
        result
    }
}

impl DohResolver for WinHttpDoh {
    fn post(&self, wire_query: &[u8]) -> Result<Vec<u8>, String> {
        // Blocking call; invoked on a dedicated worker thread by the engine
        // loop, with a timeout enforced by WinHTTP.
        self.post_inner(wire_query)
    }
}

fn wide_ptr(v: &[u16]) -> *const u16 {
    v.as_ptr()
}
