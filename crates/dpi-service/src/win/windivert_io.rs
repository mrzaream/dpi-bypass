//! WinDivert-backed `PacketIo`: captures outbound TCP 80/443, UDP 443 and
//! DNS, and injects modified packets back into the outbound path.

#![cfg(windows)]

use std::path::Path;
use std::sync::Arc;

use super::ffi::{
    self, wide, Overlapped, WindivertAddress, WinDivertApi, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED, WAIT_OBJECT_0,
    WAIT_TIMEOUT, WINDIVERT_LAYER_NETWORK, WINDIVERT_PARAM_QUEUE_LENGTH, WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_TIME,
    WINDIVERT_SHUTDOWN_BOTH,
};
use crate::runner::PacketIo;

/// Only traffic the engine can act on is captured. Everything else — other
/// ports, inbound traffic, loopback — never leaves the kernel queue.
///
/// WinDivert's `outbound` keyword also matches loopback packets; `not
/// loopback` keeps local IPC/DNS stub-resolver traffic out of the engine.
pub const FILTER: &str = "outbound and !loopback and (tcp.DstPort == 443 or tcp.DstPort == 80 or udp.DstPort == 443 or udp.DstPort == 53)";

pub struct WindivertIo {
    api: Arc<WinDivertApi>,
    handle: ffi::HANDLE,
    overlapped: Box<Overlapped>,
    event: ffi::HANDLE,
    pending: bool,
    addr: Box<WindivertAddress>,
    addr_len: Box<u32>,
    recv_len: Box<u32>,
    /// Inbound packets injected (DNS replies) — never re-captured because the
    /// filter only takes outbound packets.
    pub sent_inbound: u64,
    pub sent_outbound: u64,
}

// The handle is owned by this struct only and used from the capture thread.
unsafe impl Send for WindivertIo {}

impl WindivertIo {
    /// Open the WinDivert handle. `dll_dir` must contain the hash-verified
    /// WinDivert.dll and WinDivert64.sys.
    pub fn open(dll_dir: &Path) -> Result<Self, String> {
        let api = Arc::new(WinDivertApi::load(&dll_dir.join("WinDivert.dll"))?);
        let filter = wide(FILTER);
        let handle = unsafe { (api.open)(filter.as_ptr(), WINDIVERT_LAYER_NETWORK, 0, 0) };
        // INVALID_HANDLE_VALUE == -1
        if handle.is_null() || handle as isize == -1 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "WinDivertOpen failed: {err}. The service must run as Administrator/SYSTEM, and WinDivert64.sys must be next to WinDivert.dll."
            ));
        }
        // Bounded queue: 512 packets, 2 s max queue time, 1 MiB buffer.
        unsafe {
            (api.set_param)(handle, WINDIVERT_PARAM_QUEUE_LENGTH, 512);
            (api.set_param)(handle, WINDIVERT_PARAM_QUEUE_TIME, 2000);
            (api.set_param)(handle, WINDIVERT_PARAM_QUEUE_SIZE, 1024 * 1024);
        }
        let event = unsafe { ffi::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            unsafe {
                (api.close)(handle);
            }
            return Err(format!("CreateEventW failed: {}", std::io::Error::last_os_error()));
        }
        let mut overlapped = Box::new(Overlapped::zeroed());
        overlapped.h_event = event;
        Ok(Self {
            api,
            handle,
            overlapped,
            event,
            pending: false,
            addr: Box::new(WindivertAddress::default()),
            addr_len: Box::new(std::mem::size_of::<WindivertAddress>() as u32),
            recv_len: Box::new(0),
            sent_inbound: 0,
            sent_outbound: 0,
        })
    }

    fn complete(&mut self, buf: &mut [u8]) -> Result<Option<usize>, String> {
        let mut transferred: u32 = 0;
        let ok = unsafe { ffi::GetOverlappedResult(self.handle, &mut *self.overlapped, &mut transferred, 0) };
        if ok != 0 {
            let n = (*self.recv_len).min(buf.len() as u32) as usize;
            let _ = transferred;
            return Ok(Some(n));
        }
        let err = unsafe { ffi::GetLastError() };
        if err == ERROR_OPERATION_ABORTED || err == ERROR_NO_DATA {
            return Err("stopped".into());
        }
        Err(format!("WinDivertRecvEx completion failed: error {err}"))
    }

    fn start_recv(&mut self, buf: &mut [u8]) -> Result<Option<usize>, String> {
        *self.recv_len = 0;
        *self.addr_len = std::mem::size_of::<WindivertAddress>() as u32;
        *self.addr = WindivertAddress::default();
        unsafe { ffi::ResetEvent(self.event) };
        self.overlapped.internal = 0;
        self.overlapped.internal_high = 0;
        self.overlapped.offset = 0;
        self.overlapped.offset_high = 0;
        let ok = unsafe {
            (self.api.recvex)(
                self.handle,
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                buf.len() as u32,
                &mut *self.recv_len,
                0,
                &mut *self.addr,
                &mut *self.addr_len,
                &mut *self.overlapped,
            )
        };
        if ok != 0 {
            return Ok(Some((*self.recv_len).min(buf.len() as u32) as usize));
        }
        let err = unsafe { ffi::GetLastError() };
        if err == ERROR_IO_PENDING {
            self.pending = true;
            Ok(None)
        } else if err == ERROR_NO_DATA {
            Err("stopped".into())
        } else {
            Err(format!("WinDivertRecvEx failed: error {err}"))
        }
    }
}

impl PacketIo for WindivertIo {
    fn recv(&mut self, buf: &mut [u8], wait_ms: u32) -> Result<Option<usize>, String> {
        if !self.pending {
            if let Some(n) = self.start_recv(buf)? {
                return Ok(Some(n));
            }
        }
        // A receive is pending; wait for data or timeout.
        let w = unsafe { ffi::WaitForSingleObject(self.event, wait_ms) };
        match w {
            WAIT_OBJECT_0 => {
                self.pending = false;
                self.complete(buf)
            }
            WAIT_TIMEOUT => Ok(None),
            _ => {
                self.pending = false;
                Err(format!("WaitForSingleObject failed: {}", std::io::Error::last_os_error()))
            }
        }
    }

    fn send(&mut self, packet: &[u8], outbound: bool) -> Result<(), String> {
        if packet.is_empty() || packet.len() > 0xFFFF {
            return Err("refusing to inject empty or oversized packet".into());
        }
        let is_ipv6 = packet[0] >> 4 == 6;
        // The Impostor bit marks packets injected by a driver so that any
        // WinDivert handle that captures them again (including a second
        // handle at lower priority) can recognise them; our own handle never
        // re-captures what it injected, and the engine's fingerprint tracker
        // is a second line of defence.
        let addr = WindivertAddress::inject(outbound, is_ipv6, true);
        let mut sent: u32 = 0;
        let ok = unsafe {
            (self.api.send)(
                self.handle,
                packet.as_ptr() as *const std::ffi::c_void,
                packet.len() as u32,
                &mut sent,
                &addr,
            )
        };
        if ok == 0 {
            return Err(format!("WinDivertSend failed: {}", std::io::Error::last_os_error()));
        }
        if sent as usize != packet.len() {
            return Err(format!("WinDivertSend sent {sent} of {} bytes", packet.len()));
        }
        if outbound {
            self.sent_outbound += 1;
        } else {
            self.sent_inbound += 1;
        }
        Ok(())
    }
}

impl Drop for WindivertIo {
    fn drop(&mut self) {
        if self.pending {
            unsafe {
                ffi::CancelIoEx(self.handle, &mut *self.overlapped);
            }
            self.pending = false;
        }
        unsafe {
            (self.api.shutdown)(self.handle, WINDIVERT_SHUTDOWN_BOTH);
            (self.api.close)(self.handle);
            ffi::CloseHandle(self.event);
        }
    }
}
