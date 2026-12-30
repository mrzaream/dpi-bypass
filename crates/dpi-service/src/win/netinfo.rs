//! Network identity for per-network profiles: the default gateway and the
//! interface index it is reached through. Different access networks (home
//! Wi-Fi, mobile hotspot, office LAN) almost always differ in gateway, so the
//! pair is a stable, privacy-neutral network key that needs no external
//! lookup.

#![cfg(windows)]

use super::ffi::{LPCWSTR, LPVOID};

const NO_ERROR: u32 = 0;
const AF_INET: u32 = 2;
const MIB_IPFORWARD_ROW_SIZE: usize = 56; // 14 DWORDs
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

#[link(name = "iphlpapi")]
extern "system" {
    fn GetIpForwardTable(p_ip_forward_table: LPVOID, pdw_size: *mut u32, b_order: i32) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lp_module_name: LPCWSTR) -> *mut core::ffi::c_void;
}

/// Derive the network id. `DPI_BYPASS_NETWORK_ID` overrides (handy for
/// testing or kiosk deployments).
pub fn network_id() -> String {
    if let Ok(v) = std::env::var("DPI_BYPASS_NETWORK_ID") {
        let v = v.trim();
        if !v.is_empty() && v.len() <= 64 && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return v.to_string();
        }
    }
    match default_route() {
        Some((gateway, if_index)) => format!("gw-{gateway}-if{if_index}"),
        None => "no-default-route".to_string(),
    }
}

/// (gateway dotted-quad, interface index) of the best default route.
fn default_route() -> Option<(String, u32)> {
    unsafe {
        let mut size: u32 = 0;
        let ret = GetIpForwardTable(std::ptr::null_mut(), &mut size, 0);
        if ret != ERROR_INSUFFICIENT_BUFFER && ret != NO_ERROR {
            return None;
        }
        if !(4..=4 * 1024 * 1024).contains(&size) {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let ret = GetIpForwardTable(buf.as_mut_ptr() as LPVOID, &mut size, 0);
        if ret != NO_ERROR {
            return None;
        }
        let num = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
        // Defend against inconsistent table sizes.
        let max_rows = (buf.len().saturating_sub(4)) / MIB_IPFORWARD_ROW_SIZE;
        let rows = (num as usize).min(max_rows);
        let dword = |off: usize| -> u32 { u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) };
        let mut best: Option<(u32, String, u32)> = None; // (metric, gateway, ifindex)
        for i in 0..rows {
            let base = 4 + i * MIB_IPFORWARD_ROW_SIZE;
            let dest = dword(base);
            let mask = dword(base + 4);
            let next_hop = dword(base + 12);
            let if_index = dword(base + 16);
            let row_type = dword(base + 20);
            let proto = dword(base + 24);
            let metric1 = dword(base + 36);
            // Only IPv4 default routes learned via the normal stack.
            if dest != 0 || mask != 0 || proto != AF_INET || next_hop == 0 || row_type == 3 {
                // type 3 = MIB_IPROUTE_TYPE_INVALID
                continue;
            }
            let gw = format!("{}.{}.{}.{}", next_hop & 0xff, (next_hop >> 8) & 0xff, (next_hop >> 16) & 0xff, (next_hop >> 24) & 0xff);
            match &best {
                Some((m, _, _)) if *m <= metric1 => {}
                _ => best = Some((metric1, gw, if_index)),
            }
        }
        best.map(|(_, gw, idx)| (gw, idx))
    }
}

/// Kept to make sure the module links even if `GetModuleHandleW` is unused.
#[allow(dead_code)]
fn _module_handle() -> *mut core::ffi::c_void {
    unsafe { GetModuleHandleW(std::ptr::null()) }
}
