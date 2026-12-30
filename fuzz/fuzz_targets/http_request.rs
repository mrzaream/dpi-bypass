#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(info) = dpi_core::http::parse_http_request(data) {
        assert!(info.host_name_range.end <= data.len());
        assert!(info.host_value_range.end <= data.len());
        assert!(info.header_end <= data.len());
        let mut copy = data.to_vec();
        let _ = dpi_core::http::apply_host_case_variation(&mut copy, &info, data.len() as u64);
        if let Ok(info2) = dpi_core::http::parse_http_request(&copy) {
            assert_eq!(info.host, info2.host);
        }
    }
    let _ = dpi_core::http::looks_like_http_prefix(data);
});
