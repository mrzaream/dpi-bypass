#![no_main]
use libfuzzer_sys::fuzz_target;

use dpi_core::{Config, Engine};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    // First byte chooses the strategy preset; the rest is fed as packet bytes
    // in small chunks with an advancing clock.
    let presets = dpi_core::autotune::presets();
    let mut cfg = Config::default();
    cfg.strategy = presets[(data[0] as usize) % presets.len()].clone();
    cfg.max_flows = 64;
    cfg.hold_timeout_ms = 50;
    let mut engine = Engine::new(&cfg);
    let mut now = 0u64;
    for chunk in data[1..].chunks(96) {
        let _ = engine.handle(chunk, now);
        now += 2;
        // Occasionally tick to exercise hold flush paths.
        let _ = engine.tick(now + 30);
    }
    let _ = engine.tick(now + 10_000);
    // Bounded-memory invariants.
    assert!(engine.active_flow_count() <= cfg.max_flows + 1);
    let _ = engine.take_events();
});
