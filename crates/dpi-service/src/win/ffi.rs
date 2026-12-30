//! Raw FFI for the WinDivert user-mode DLL and WinHTTP. Windows only.

#![cfg(windows)]
#![allow(non_snake_case, non_upper_case_globals, non_camel_case_types, dead_code)]

use std::ffi::c_void;

pub type HANDLE = *mut c_void;
pub type BOOL = i32;
pub type UINT = u32;
pub type UINT64 = u64;
pub type INT64 = i64;
pub type DWORD = u32;
pub type DWORD_PTR = usize;
pub type LPVOID = *mut c_void;
pub type LPCVOID = *const c_void;
pub type LPCWSTR = *const u16;
pub type WinChar = u16;

#[link(name = "kernel32")]
extern "system" {
    pub fn LoadLibraryW(lpLibFileName: LPCWSTR) -> *mut c_void;
    pub fn GetProcAddress(hModule: *mut c_void, lpProcName: *const u8) -> *mut c_void;
    pub fn FreeLibrary(hLibModule: *mut c_void) -> BOOL;
    pub fn GetLastError() -> DWORD;
    pub fn CreateEventW(lpEventAttributes: *const c_void, bManualReset: BOOL, bInitialState: BOOL, lpName: LPCWSTR) -> HANDLE;
    pub fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) -> DWORD;
    pub fn ResetEvent(hEvent: HANDLE) -> BOOL;
    pub fn CloseHandle(hObject: HANDLE) -> BOOL;
    pub fn GetOverlappedResult(hFile: HANDLE, lpOverlapped: *mut Overlapped, lpNumberOfBytesTransferred: *mut DWORD, bWait: BOOL) -> BOOL;
    pub fn CancelIoEx(hFile: HANDLE, lpOverlapped: *mut Overlapped) -> BOOL;
    pub fn GetTickCount64() -> u64;
    pub fn LocalFree(hMem: *mut c_void) -> *mut c_void;
}

pub const ERROR_SUCCESS: DWORD = 0;
pub const ERROR_IO_PENDING: DWORD = 997;
pub const ERROR_NO_DATA: DWORD = 232;
pub const ERROR_OPERATION_ABORTED: DWORD = 995;
pub const WAIT_OBJECT_0: DWORD = 0;
pub const WAIT_TIMEOUT: DWORD = 258;

/// OVERLAPPED (32 bytes on x64, 20 on x86).
#[repr(C)]
#[derive(Debug)]
pub struct Overlapped {
    pub internal: usize,
    pub internal_high: usize,
    pub offset: u32,
    pub offset_high: u32,
    pub h_event: HANDLE,
}

impl Overlapped {
    pub fn zeroed() -> Self {
        Self { internal: 0, internal_high: 0, offset: 0, offset_high: 0, h_event: std::ptr::null_mut() }
    }
}

/// UTF-16, NUL-terminated copy of `s`.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 80-byte WinDivert address structure (see windivert.h, WINDIVERT_ADDRESS).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct WindivertAddress {
    pub timestamp: i64,
    pub bits: u32,
    pub reserved2: u32,
    pub data: [u8; 64],
}

impl Default for WindivertAddress {
    fn default() -> Self {
        Self { timestamp: 0, bits: 0, reserved2: 0, data: [0u8; 64] }
    }
}

impl WindivertAddress {
    pub fn layer(&self) -> u32 {
        self.bits & 0xff
    }
    pub fn outbound(&self) -> bool {
        (self.bits >> 17) & 1 != 0
    }
    pub fn set_outbound(&mut self, v: bool) {
        if v {
            self.bits |= 1 << 17;
        } else {
            self.bits &= !(1 << 17);
        }
    }
    pub fn impostor(&self) -> bool {
        (self.bits >> 19) & 1 != 0
    }
    pub fn ipv6(&self) -> bool {
        (self.bits >> 20) & 1 != 0
    }
    pub fn ip_checksum(&self) -> bool {
        (self.bits >> 21) & 1 != 0
    }
    pub fn tcp_checksum(&self) -> bool {
        (self.bits >> 22) & 1 != 0
    }
    pub fn udp_checksum(&self) -> bool {
        (self.bits >> 23) & 1 != 0
    }
    /// Construct an address for injecting an outbound packet at the network layer.
    pub fn inject(outbound: bool, is_ipv6: bool, impostor: bool) -> Self {
        WindivertAddress {
            // WINDIVERT_LAYER_NETWORK = 0 in the low byte; event = 0.
            bits: if outbound { 1 << 17 } else { 0 } | if impostor { 1 << 19 } else { 0 } | if is_ipv6 { 1 << 20 } else { 0 },
            ..WindivertAddress::default()
        }
    }
}

pub const WINDIVERT_LAYER_NETWORK: u32 = 0;
pub const WINDIVERT_SHUTDOWN_RECV: i32 = 1;
pub const WINDIVERT_SHUTDOWN_SEND: i32 = 2;
pub const WINDIVERT_SHUTDOWN_BOTH: i32 = 3;
pub const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
pub const WINDIVERT_FLAG_DROP: u64 = 0x0002;
pub const WINDIVERT_FLAG_NO_INSTALL: u64 = 0x0010;

pub const WINDIVERT_PARAM_QUEUE_LENGTH: u32 = 0;
pub const WINDIVERT_PARAM_QUEUE_TIME: u32 = 1;
pub const WINDIVERT_PARAM_QUEUE_SIZE: u32 = 2;

/// Signatures of the WinDivert entry points (windivert.h), resolved from
/// WinDivert.dll at runtime. Named here so the `transmute`s below carry
/// their target type explicitly and can be checked against the header.
type FnOpen = unsafe extern "system" fn(LPCWSTR, u32, i16, u64) -> HANDLE;
type FnRecv = unsafe extern "system" fn(HANDLE, *mut c_void, u32, *mut u32, *mut WindivertAddress) -> BOOL;
type FnRecvEx = unsafe extern "system" fn(
    HANDLE,
    *mut c_void,
    u32,
    *mut u32,
    u64,
    *mut WindivertAddress,
    *mut u32,
    *mut Overlapped,
) -> BOOL;
type FnSend = unsafe extern "system" fn(HANDLE, *const c_void, u32, *mut u32, *const WindivertAddress) -> BOOL;
type FnShutdown = unsafe extern "system" fn(HANDLE, i32) -> BOOL;
type FnClose = unsafe extern "system" fn(HANDLE) -> BOOL;
type FnSetParam = unsafe extern "system" fn(HANDLE, u32, u64) -> BOOL;

pub struct WinDivertApi {
    pub module: *mut c_void,
    pub open: FnOpen,
    pub recv: FnRecv,
    pub recvex: FnRecvEx,
    pub send: FnSend,
    pub shutdown: FnShutdown,
    pub close: FnClose,
    pub set_param: FnSetParam,
}

unsafe impl Send for WinDivertApi {}
unsafe impl Sync for WinDivertApi {}

impl WinDivertApi {
    /// Load `WinDivert.dll` from `dll_path` (the signed copy shipped next to
    /// the service). Fails with a clear message when the DLL is missing.
    pub fn load(dll_path: &std::path::Path) -> Result<Self, String> {
        let wide: Vec<u16> = dll_path.as_os_str().to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            return Err(format!("cannot load WinDivert.dll from {}: error {}", dll_path.display(), std::io::Error::last_os_error()));
        }
        unsafe fn sym(module: *mut c_void, name: &str) -> Result<*mut c_void, String> {
            let mut z = name.as_bytes().to_vec();
            z.push(0);
            let p = unsafe { GetProcAddress(module, z.as_ptr()) };
            if p.is_null() {
                return Err(format!("WinDivert.dll is missing export {name}"));
            }
            Ok(p)
        }
        let result = (|| -> Result<Self, String> {
            let open: FnOpen = unsafe { std::mem::transmute(sym(module, "WinDivertOpen")?) };
            let recv: FnRecv = unsafe { std::mem::transmute(sym(module, "WinDivertRecv")?) };
            let recvex: FnRecvEx = unsafe { std::mem::transmute(sym(module, "WinDivertRecvEx")?) };
            let send: FnSend = unsafe { std::mem::transmute(sym(module, "WinDivertSend")?) };
            let shutdown: FnShutdown = unsafe { std::mem::transmute(sym(module, "WinDivertShutdown")?) };
            let close: FnClose = unsafe { std::mem::transmute(sym(module, "WinDivertClose")?) };
            let set_param: FnSetParam = unsafe { std::mem::transmute(sym(module, "WinDivertSetParam")?) };
            Ok(Self { module, open, recv, recvex, send, shutdown, close, set_param })
        })();
        if result.is_err() {
            unsafe { FreeLibrary(module) };
        }
        result
    }
}

impl Drop for WinDivertApi {
    fn drop(&mut self) {
        if !self.module.is_null() {
            unsafe { FreeLibrary(self.module) };
            self.module = std::ptr::null_mut();
        }
    }
}

// ---------------------------------------------------------------------------
// WinHTTP
// ---------------------------------------------------------------------------

pub mod winhttp {
    use super::*;

    pub const ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
    pub const FLAG_SECURE: u32 = 0x0080_0000;
    pub const QUERY_STATUS: u32 = 19;

    pub fn AGENT_W() -> LPCWSTR {
        // "DpiBypass/0.1" UTF-16, null-terminated, 'static.
        static AGENT: [u16; 13] = [
            b'D' as u16, b'p' as u16, b'i' as u16, b'B' as u16, b'y' as u16, b'p' as u16, b'a' as u16, b's' as u16, b's' as u16, b'/' as u16, b'0' as u16, b'.' as u16, 0,
        ];
        AGENT.as_ptr()
    }

    #[link(name = "winhttp")]
    extern "system" {
        pub fn WinHttpOpen(pszAgentW: LPCWSTR, dwAccessType: DWORD, pszProxyW: LPCWSTR, pszProxyBypassW: LPCWSTR, dwFlags: DWORD) -> HANDLE;
        pub fn WinHttpConnect(hSession: HANDLE, pswzServerName: LPCWSTR, nServerPort: u16, dwReserved: DWORD) -> HANDLE;
        pub fn WinHttpOpenRequest(
            hConnect: HANDLE,
            pwszVerb: LPCWSTR,
            pwszObjectName: LPCWSTR,
            pwszVersion: LPCWSTR,
            pwszReferrer: LPCWSTR,
            ppwszAcceptTypes: *const LPCWSTR,
            dwFlags: DWORD,
        ) -> HANDLE;
        pub fn WinHttpSendRequest(
            hRequest: HANDLE,
            lpszHeaders: LPCWSTR,
            dwHeadersLength: DWORD,
            lpOptional: LPVOID,
            dwOptionalLength: DWORD,
            dwTotalLength: DWORD,
            dwContext: DWORD_PTR,
        ) -> BOOL;
        pub fn WinHttpReceiveResponse(hRequest: HANDLE, lpReserved: LPVOID) -> BOOL;
        pub fn WinHttpQueryHeaders(
            hRequest: HANDLE,
            dwInfoLevel: DWORD,
            pwszName: LPCWSTR,
            lpBuffer: LPVOID,
            lpdwBufferLength: *mut DWORD,
            lpdwIndex: *mut DWORD,
        ) -> BOOL;
        pub fn WinHttpQueryDataAvailable(hRequest: HANDLE, lpdwNumberOfBytesAvailable: *mut DWORD) -> BOOL;
        pub fn WinHttpReadData(hRequest: HANDLE, lpBuffer: LPVOID, dwNumberOfBytesToRead: DWORD, lpdwNumberOfBytesRead: *mut DWORD) -> BOOL;
        pub fn WinHttpSetTimeouts(hInternet: HANDLE, nResolveTimeout: i32, nConnectTimeout: i32, nSendTimeout: i32, nReceiveTimeout: i32) -> BOOL;
        pub fn WinHttpCloseHandle(hInternet: HANDLE) -> BOOL;
    }
}
