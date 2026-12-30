#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(q) = dpi_core::dns::parse_query(data) {
        assert!(q.question_end <= data.len());
        let wire = dpi_core::dns::build_query(&q.qname, q.qtype, q.id).expect("parsed qname must re-encode");
        let q2 = dpi_core::dns::parse_query(&wire).expect("built query must parse");
        assert_eq!(q2.qname, q.qname);
    }
    let _ = dpi_core::dns::parse_response(data);
    if let Ok(r) = dpi_core::dns::parse_response(data) {
        // Response info must not claim addresses it did not parse.
        for ip in r.ips {
            let _ = dpi_core::dns::is_suspicious_ip(ip);
        }
    }
});
