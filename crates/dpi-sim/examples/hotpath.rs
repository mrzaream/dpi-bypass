//! Micro-benchmark for the per-packet hot path of `dpi_core::Engine`.
//!
//! Run with `cargo run --release -p dpi-sim --example hotpath`.
//! It measures two things offline (no WinDivert needed):
//!   1. `established` — packets belonging to flows that were already decided
//!      and passed through untouched. This is the overwhelming majority of
//!      traffic on a real machine, so its cost per packet is the number that
//!      matters for "minimal overhead on unaffected traffic".
//!   2. `decide` — the one-off cost of collecting a ClientHello and running a
//!      strategy for a new included flow.

use std::net::Ipv4Addr;
use std::time::Instant;

use dpi_core::config::Config;
use dpi_core::engine::{Engine, Instruction};
use dpi_core::packet::{TCP_ACK, TCP_PSH, TCP_SYN};
use dpi_core::tls;
use dpi_sim::packet::ipv4_tcp;

const FLOWS: u16 = 256;
const ROUNDS: usize = 400; // ROUNDS * FLOWS packets per measurement

fn run_established(config: &Config, label: &str) {
    let mut engine = Engine::new(config);
    let src = Ipv4Addr::new(10, 0, 0, 2);
    let dst = Ipv4Addr::new(93, 184, 215, 14);
    // Pre-build a pool of packets (one per flow) that sit well past the
    // decided ClientHello, i.e. ordinary payload traffic on established flows.
    let mut pool = Vec::new();
    for f in 0..FLOWS {
        let sport = 30000 + f;
        let syn = ipv4_tcp(src, dst, sport, 443, 1000, 0, TCP_SYN, &[]);
        let hello = tls::build_client_hello("example.org", f as u64);
        let first = ipv4_tcp(src, dst, sport, 443, 1001, 5001, TCP_ACK | TCP_PSH, &hello);
        engine.handle(&syn, 1);
        engine.handle(&first, 2);
        let payload = [0x42u8; 1200];
        let seq = 1001u32.wrapping_add(hello.len() as u32);
        pool.push(ipv4_tcp(src, dst, sport, 443, seq, 5001, TCP_ACK, &payload));
    }
    engine.take_events();
    let before = engine.stats().clone();
    // The service calls `handle_into` with a reused instruction buffer; the
    // allocating `handle` wrapper is measured separately below.
    let mut buf: Vec<Instruction> = Vec::with_capacity(4);
    let start = Instant::now();
    let mut anomalies = 0usize;
    for r in 0..ROUNDS {
        for p in &pool {
            buf.clear();
            engine.handle_into(p, 10 + r as u64, &mut buf);
            if buf.len() != 1 || !matches!(buf[0], Instruction::PassOriginal) {
                anomalies += 1;
            }
        }
    }
    let elapsed = start.elapsed();
    let packets = (ROUNDS * pool.len()) as f64;
    let per = elapsed.as_nanos() as f64 / packets;
    let after = engine.stats().clone();
    println!(
        "{label:<12} established: {per:>7.1} ns/packet  (handle_into; {packets:.0} pkts in {:.1} ms, anomalies={anomalies}, seen={}->{})",
        elapsed.as_secs_f64() * 1e3,
        before.packets_seen,
        after.packets_seen
    );
    assert_eq!(anomalies, 0);
    assert_eq!(after.packets_modified, before.packets_modified);

    // Same packets through the allocating convenience wrapper.
    let start = Instant::now();
    for r in 0..ROUNDS {
        for p in &pool {
            std::hint::black_box(engine.handle(p, 10 + r as u64));
        }
    }
    let per_alloc = start.elapsed().as_nanos() as f64 / packets;
    println!("{label:<12} established: {per_alloc:>7.1} ns/packet  (handle, allocates the result Vec)");
}

fn run_decide(config: &Config, label: &str) {
    let src = Ipv4Addr::new(10, 0, 0, 2);
    let dst = Ipv4Addr::new(142, 250, 185, 78);
    let hello = tls::build_client_hello("www.youtube.com", 7);
    // Each iteration uses a fresh flow so the engine collects and decides.
    let mut packets = Vec::new();
    for f in 0..1024u16 {
        let sport = 40000 + f;
        let syn = ipv4_tcp(src, dst, sport, 443, 1000, 0, TCP_SYN, &[]);
        let first = ipv4_tcp(src, dst, sport, 443, 1001, 5001, TCP_ACK | TCP_PSH, &hello);
        packets.push((syn, first));
    }
    let mut engine = Engine::new(config);
    let mut total = 0usize;
    let start = Instant::now();
    for (i, (syn, first)) in packets.iter().enumerate() {
        engine.handle(syn, 10 + i as u64);
        let out = engine.handle(first, 11 + i as u64);
        if out.iter().any(|x| matches!(x, Instruction::Send { .. })) {
            total += 1;
        }
    }
    let elapsed = start.elapsed();
    let per = elapsed.as_nanos() as f64 / packets.len() as f64;
    println!(
        "{label:<12} decide:      {per:>7.1} ns/flow    ({} flows, desynced={total}, modified={})",
        packets.len(),
        engine.stats().packets_modified
    );
}

fn main() {
    let cfg = Config::default();
    run_established(&cfg, "default");
    run_decide(&cfg, "default");
}
