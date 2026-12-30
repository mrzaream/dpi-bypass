#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = dpi_core::packet::parse_packet(data);
    let _ = dpi_core::packet::canonical_fingerprint(data);
    let _ = dpi_core::packet::normalize_packet(data);
});
