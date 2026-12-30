#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(info) = dpi_core::tls::parse_client_hello(data) {
        // Any parsed SNI range must be in bounds and point at an ASCII hostname.
        if let Some(r) = info.sni_range {
            assert!(r.end <= data.len());
            assert!(std::str::from_utf8(&data[r]).is_ok());
        }
        let _ = dpi_core::tls::looks_like_tls_prefix(data);
    }
    // Decoy builder must round-trip for any host-like string.
    if let Ok(s) = std::str::from_utf8(data) {
        if dpi_core::tls::valid_hostname(s) {
            let rec = dpi_core::tls::build_client_hello(s, data.len() as u64);
            let info = dpi_core::tls::parse_client_hello(&rec).expect("built hello must parse");
            assert_eq!(info.sni.as_deref(), Some(s.to_ascii_lowercase().as_str()));
        }
    }
});
