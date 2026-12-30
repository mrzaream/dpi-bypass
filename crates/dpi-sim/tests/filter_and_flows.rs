//! Integration tests: real engine + simulated DPI filter + simulated server.

use std::net::{Ipv4Addr, Ipv6Addr};

use dpi_core::autotune;
use dpi_core::dns;
use dpi_core::engine::{Engine, Instruction};
use dpi_core::packet::{self, TCP_ACK, TCP_PSH, TCP_SYN};
use dpi_core::tls;
use dpi_core::Config;
use dpi_sim::filter::{FilterAction, FilterMode, FilterRule};
use dpi_sim::harness::drive;
use dpi_sim::packet::{http_request, ipv4_udp, ipv6_tcp, packet_checksums_valid};
use dpi_sim::{Client, DpiFilter, TcpServer};

const YT_HELLO_SEED: u64 = 42;
const X_SEED: u64 = 43;

fn engine_with(preset: &str, tweak: impl FnOnce(&mut Config)) -> Engine {
    let mut cfg = Config { strategy: autotune::find_preset(preset).expect("preset exists"), ..Config::default() };
    tweak(&mut cfg);
    Engine::new(&cfg)
}

fn hello(sni: &str, seed: u64) -> Vec<u8> {
    tls::build_client_hello(sni, seed)
}

/// Run a complete flow (SYN + hello given as `segments`) through the engine,
/// filter and server. Returns (drive results, server).
fn run_flow(engine: &mut Engine, filter: &mut DpiFilter, segments: &[Vec<u8>], port: u16, recapture: bool) -> (Vec<dpi_sim::DriveResult>, TcpServer) {
    let mut client = Client::new(port);
    client.dport = port;
    let mut server = TcpServer::new(5000);
    let mut now = 1_000u64;
    let results = dpi_sim::harness::syn_and_send(engine, filter, &mut server, &mut client, segments, &mut now, recapture);
    (results, server)
}

/// A TCP flow that does NOT go through the engine (for filter baselines).
fn direct_flow(filter: &mut DpiFilter, segments: &[Vec<u8>], port: u16) -> (bool, TcpServer) {
    let mut client = Client::new(port);
    client.dport = port;
    let mut server = TcpServer::new(5000);
    let syn = client.syn();
    let (pass, rst) = filter.inspect(&syn);
    assert!(pass && rst.is_none());
    server.on_segment(&syn);
    let mut reset = false;
    for seg in segments {
        let pkt = client.data(seg);
        let (pass, rst) = filter.inspect(&pkt);
        if rst.is_some() {
            reset = true;
            break;
        }
        if pass {
            server.on_segment(&pkt);
        }
    }
    (reset, server)
}

#[test]
fn filter_blocks_unsplit_client_hello_and_allows_clean_domain() {
    let mut filter = DpiFilter::new(FilterRule::default());
    let yt = hello("www.youtube.com", YT_HELLO_SEED);
    let (reset, server) = direct_flow(&mut filter, std::slice::from_ref(&yt), 443);
    assert!(reset, "filter should reset unsplit blocked ClientHello");
    assert!(server.received.is_empty());

    let mut filter = DpiFilter::new(FilterRule::default());
    let ok = hello("www.example.org", 7);
    let (reset, server) = direct_flow(&mut filter, std::slice::from_ref(&ok), 444);
    assert!(!reset);
    assert_eq!(server.received, ok);
}

#[test]
fn filter_per_segment_mode_is_defeated_by_plain_split() {
    // Baseline: single segment gets reset.
    let rule = FilterRule { mode: FilterMode::PerSegment, ..FilterRule::default() };
    let mut filter = DpiFilter::new(rule.clone());
    let yt = hello("www.youtube.com", YT_HELLO_SEED);
    let (reset, _) = direct_flow(&mut filter, std::slice::from_ref(&yt), 443);
    assert!(reset);

    // Engine with plain SNI split bypasses a per-segment filter.
    let mut engine = engine_with("split_sni", |_| {});
    let mut filter = DpiFilter::new(rule);
    let (results, server) = run_flow(&mut engine, &mut filter, std::slice::from_ref(&yt), 443, true);
    assert!(!results.iter().any(|r| r.any_reset()));
    assert_eq!(server.received, yt, "server must reassemble the exact ClientHello");
    assert!(engine.stats().flows_desynced >= 1);
    // Every emitted packet must be checksum-valid (no decoy in this strategy).
    assert!(results.iter().all(|r| r.emitted_packets_ok()));
}

#[test]
fn reassembling_filter_defeats_plain_split_but_not_low_ttl_decoy() {
    let yt = hello("www.youtube.com", YT_HELLO_SEED);
    // Plain split vs reassembling filter: blocked.
    let mut engine = engine_with("split_sni", |_| {});
    let mut filter = DpiFilter::new(FilterRule::default());
    let (results, server) = run_flow(&mut engine, &mut filter, std::slice::from_ref(&yt), 443, false);
    assert!(results.iter().any(|r| r.any_reset()), "reassembling DPI should still see SNI");
    let _ = server;

    // Low-TTL fake ClientHello first: filter latches onto decoy SNI -> allow.
    let mut engine = engine_with("fake_ttl_split", |_| {});
    let mut filter = DpiFilter::new(FilterRule::default());
    let (results, server) = run_flow(&mut engine, &mut filter, std::slice::from_ref(&yt), 443, true);
    assert!(!results.iter().any(|r| r.any_reset()));
    assert_eq!(server.received, yt, "real ClientHello must reach the server intact");
    assert!(server.expired_ttl_drops >= 1, "low-TTL decoy must not reach the server");
    assert!(engine.stats().decoys_sent >= 1);
    // The decoy itself is a well-formed ClientHello for the default decoy host.
    let emitted: Vec<&Vec<u8>> = results.iter().flat_map(|r| r.emitted.iter()).collect();
    assert!(!emitted.is_empty());
    let info = packet::parse_packet(emitted[0]).unwrap();
    assert_eq!(info.ttl, 4);
    let sni = tls::parse_client_hello(info.payload(emitted[0])).unwrap().sni.unwrap();
    assert_eq!(sni, "www.microsoft.com");
}

#[test]
fn bad_checksum_decoy_only_works_against_checksum_blind_filter() {
    let yt = hello("www.youtube.com", YT_HELLO_SEED);
    // Checksum-blind filter: decoy is inspected and latches the connection -> allow.
    let mut engine = engine_with("fake_badsum_split", |_| {});
    let mut filter = DpiFilter::new(FilterRule { checksum_aware: false, ..FilterRule::default() });
    let (results, server) = run_flow(&mut engine, &mut filter, std::slice::from_ref(&yt), 443, true);
    assert!(!results.iter().any(|r| r.any_reset()));
    assert_eq!(server.received, yt);
    assert!(server.invalid_checksum_drops >= 1, "bad-checksum decoy must be dropped by the server");
    assert!(results.iter().any(|r| r.emitted_bad_checksum));

    // Checksum-aware filter ignores the decoy and blocks the real hello.
    let mut engine = engine_with("fake_badsum_split", |_| {});
    let mut filter = DpiFilter::new(FilterRule { checksum_aware: true, ..FilterRule::default() });
    let (results, _server) = run_flow(&mut engine, &mut filter, &[yt], 443, false);
    assert!(results.iter().any(|r| r.any_reset()));
    assert!(filter.stats.invalid_checksum_skipped >= 1);
}

#[test]
fn disorder_defeats_per_segment_filter_and_server_reassembles() {
    let yt = hello("x.com", X_SEED);
    let mut engine = engine_with("split_sni_disorder", |_| {});
    let mut filter = DpiFilter::new(FilterRule { mode: FilterMode::PerSegment, ..FilterRule::default() });
    let (results, server) = run_flow(&mut engine, &mut filter, std::slice::from_ref(&yt), 443, true);
    assert!(!results.iter().any(|r| r.any_reset()));
    assert_eq!(server.received, yt, "out-of-order segments must reassemble at the server");
    // Check that the first emitted real segment is the tail of the ClientHello.
    let emitted = &results[0].emitted;
    assert!(emitted.len() >= 2);
    let first = packet::parse_packet(&emitted[0]).unwrap();
    assert!(first.tcp.unwrap().seq > 1001, "tail segment must be sent first with a higher sequence number");
    let second = packet::parse_packet(&emitted[1]).unwrap();
    assert_eq!(second.tcp.unwrap().seq, 1001, "head segment follows out of order");
}

#[test]
fn client_hello_spanning_multiple_client_segments_is_reassembled() {
    let yt = hello("www.youtube.com", YT_HELLO_SEED);
    let segs = vec![yt[..7].to_vec(), yt[7..40].to_vec(), yt[40..120].to_vec(), yt[120..].to_vec()];
    let mut engine = engine_with("fake_ttl_split", |_| {});
    let mut filter = DpiFilter::new(FilterRule::default());
    let (results, server) = run_flow(&mut engine, &mut filter, &segs, 443, true);
    assert!(!results.iter().any(|r| r.any_reset()));
    assert_eq!(server.received, yt);
    // The engine must have held the first three segments (Drop instructions).
    let held = results.iter().filter(|r| r.instructions == vec![Instruction::Drop]).count();
    assert_eq!(held, 3);
    assert!(engine.stats().flows_desynced == 1);
}

#[test]
fn incomplete_hello_flushes_untouched_after_timeout() {
    let yt = hello("www.youtube.com", YT_HELLO_SEED);
    let prefix = yt[..50].to_vec();
    let rest = yt[50..].to_vec();
    let mut engine = engine_with("split_sni", |cfg| cfg.hold_timeout_ms = 100);
    let mut filter = DpiFilter::new(FilterRule::default());
    let mut client = Client::new(4443);
    let mut server = TcpServer::new(5000);
    let mut now = 10_000u64;

    let syn = client.syn();
    drive(&mut engine, &mut filter, &mut server, &syn, &mut now, false);
    let p1 = client.data(&prefix);
    let r1 = drive(&mut engine, &mut filter, &mut server, &p1, &mut now, false);
    assert_eq!(r1.instructions, vec![Instruction::Drop]);
    assert!(server.received.is_empty());

    // Timeout: engine.tick must release the held segment untouched.
    let flushed = engine.tick(now + 150);
    assert_eq!(flushed.len(), 1);
    match &flushed[0] {
        Instruction::Send { bytes, bad_checksum } => {
            assert!(!bad_checksum);
            assert_eq!(bytes, &p1, "flushed packet must be the original bytes unchanged");
            dpi_sim::deliver(bytes, &mut filter, &mut server);
        }
        other => panic!("expected Send, got {other:?}"),
    }
    assert_eq!(server.received, prefix);

    // Later bytes pass straight through (flow already decided).
    let p2 = client.data(&rest);
    let r2 = drive(&mut engine, &mut filter, &mut server, &p2, &mut now, false);
    assert_eq!(r2.instructions, vec![Instruction::PassOriginal]);
    assert_eq!(engine.stats().hold_flushed, 1);
}

#[test]
fn excluded_and_unlisted_domains_are_untouched() {
    let ex = hello("www.example.org", 9);
    let mut engine = engine_with("fake_ttl_split", |cfg| {
        cfg.exclude_domains = vec!["example.org".into()];
    });
    let mut filter = DpiFilter::new(FilterRule::default());
    let (results, server) = run_flow(&mut engine, &mut filter, std::slice::from_ref(&ex), 443, false);
    assert!(!results.iter().any(|r| r.any_reset()));
    assert_eq!(server.received, ex);
    assert!(engine.stats().flows_excluded == 1);
    assert_eq!(engine.stats().flows_desynced, 0);
    // With recapture on, none of the packets were registered as injected.
    assert!(engine.stats().injected_recaptures == 0);
}

#[test]
fn non_included_domain_passes_through_even_when_filtered() {
    // yt is included, x.com is not; x.com traffic must be passed untouched.
    let x = hello("x.com", X_SEED);
    let mut engine = engine_with("fake_ttl_split", |cfg| {
        cfg.include_domains = vec!["youtube.com".into()];
    });
    let mut filter = DpiFilter::new(FilterRule::default());
    let (results, _server) = run_flow(&mut engine, &mut filter, std::slice::from_ref(&x), 443, false);
    // The filter resets it because the engine deliberately did not touch it.
    assert!(results.iter().any(|r| r.any_reset()));
    assert!(engine.stats().flows_excluded >= 1);
}

#[test]
fn quic_and_dns_handling() {
    let mut engine = engine_with("split_sni", |_| {});
    let client_ip = Ipv4Addr::new(10, 0, 0, 2);
    let quic = ipv4_udp(client_ip, Ipv4Addr::new(142, 250, 185, 78), 60000, 443, &[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(engine.handle(&quic, 100), vec![Instruction::Drop]);
    assert_eq!(engine.stats().quic_dropped, 1);

    // DoH interception for included domain, passthrough for others.
    let q = ipv4_udp(client_ip, Ipv4Addr::new(10, 0, 0, 1), 50000, 53, &dpi_sim::dns_query("www.youtube.com", dns::TYPE_A));
    let inst = engine.handle(&q, 200);
    match &inst[0] {
        Instruction::DohQuery { wire_query, original_packet } => {
            let parsed = dns::parse_query(wire_query).unwrap();
            assert_eq!(parsed.qname, "www.youtube.com");
            assert_eq!(parsed.qtype, dns::TYPE_A);
            assert_eq!(original_packet, &q);
        }
        other => panic!("expected DohQuery, got {other:?}"),
    }
    let q2 = ipv4_udp(client_ip, Ipv4Addr::new(10, 0, 0, 1), 50001, 53, &dpi_sim::dns_query("example.org", dns::TYPE_A));
    assert_eq!(engine.handle(&q2, 210), vec![Instruction::PassOriginal]);
}

#[test]
fn quic_can_be_left_enabled() {
    let mut engine = engine_with("split_sni", |cfg| cfg.quic_block = false);
    let quic = ipv4_udp(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(142, 250, 185, 78), 60000, 443, &[1, 2, 3]);
    assert_eq!(engine.handle(&quic, 100), vec![Instruction::PassOriginal]);
    assert_eq!(engine.stats().quic_dropped, 0);
}

#[test]
fn http_host_block_bypassed_by_decoy_and_by_split_for_per_segment_filter() {
    // HTTP on port 80 carrying Host: x.com
    let req = http_request("x.com");
    // Baseline: direct flow blocked by filter (reassembling).
    let mut filter = DpiFilter::new(FilterRule::default());
    let (reset, _) = direct_flow(&mut filter, std::slice::from_ref(&req), 80);
    assert!(reset);

    // Decoy-based combo bypasses reassembling HTTP filter.
    let mut engine = engine_with("full_combo", |_| {});
    let mut filter = DpiFilter::new(FilterRule::default());
    let (results, server) = run_flow(&mut engine, &mut filter, std::slice::from_ref(&req), 80, true);
    assert!(!results.iter().any(|r| r.any_reset()));
    // Host case variation was applied in-stream, so compare case-insensitively.
    assert_eq!(String::from_utf8(server.received.clone()).unwrap().to_ascii_lowercase(), String::from_utf8(req.clone()).unwrap().to_ascii_lowercase());

    // Host-mid split defeats per-segment filter without any decoy.
    let mut engine = engine_with("http_variant_split", |_| {});
    let mut filter = DpiFilter::new(FilterRule { mode: FilterMode::PerSegment, ..FilterRule::default() });
    let (results, server) = run_flow(&mut engine, &mut filter, std::slice::from_ref(&req), 80, false);
    assert!(!results.iter().any(|r| r.any_reset()));
    let got = String::from_utf8(server.received.clone()).unwrap();
    assert_eq!(got.to_ascii_lowercase(), String::from_utf8(req).unwrap().to_ascii_lowercase());
    // Host header name must have been case-varied.
    assert!(!got.contains("\r\nHost: x.com\r\n"));
}

#[test]
fn recaptured_injected_packets_are_not_processed_twice() {
    let yt = hello("www.youtube.com", YT_HELLO_SEED);
    let mut engine = engine_with("fake_ttl_disorder", |_| {});
    let mut filter = DpiFilter::new(FilterRule::default());
    let (results, server) = run_flow(&mut engine, &mut filter, std::slice::from_ref(&yt), 443, true);
    assert_eq!(server.received, yt);
    assert!(!results.iter().any(|r| r.any_reset()));
    let injected = results.iter().map(|r| r.emitted.len()).sum::<usize>();
    assert!(injected >= 3);
    assert_eq!(engine.stats().injected_recaptures, injected as u64);
    // Decisive: still exactly one desync, one decoy, no duplicate emission.
    assert_eq!(engine.stats().flows_desynced, 1);
    assert_eq!(engine.stats().decoys_sent, 1);
}

#[test]
fn ipv6_client_hello_is_desynced() {
    let yt = hello("www.youtube.com", YT_HELLO_SEED);
    let src: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let dst: Ipv6Addr = "2607:f8b0:4005:80b::200e".parse().unwrap();
    let mut engine = engine_with("fake_ttl_split", |_| {});
    let mut filter = DpiFilter::new(FilterRule::default());
    let mut server = TcpServer::new(5000);
    let mut now = 500u64;

    let syn = ipv6_tcp(src, dst, 40000, 443, 1000, 0, TCP_SYN, &[]);
    let r = drive(&mut engine, &mut filter, &mut server, &syn, &mut now, true);
    assert!(!r.any_reset());

    let data = ipv6_tcp(src, dst, 40000, 443, 1001, 5001, TCP_ACK | TCP_PSH, &yt);
    let r = drive(&mut engine, &mut filter, &mut server, &data, &mut now, true);
    assert!(!r.any_reset(), "IPv6 flow must be bypassed too");
    assert_eq!(server.received, yt);
    assert!(r.emitted_packets_ok());
}

#[test]
fn drop_action_filter_is_bypassed_by_decoy_but_plain_split_is_dropped() {
    let yt = hello("www.youtube.com", YT_HELLO_SEED);
    let rule = FilterRule { action: FilterAction::Drop, ..FilterRule::default() };
    let mut engine = engine_with("split_sni", |_| {});
    let mut filter = DpiFilter::new(rule.clone());
    let (results, server) = run_flow(&mut engine, &mut filter, std::slice::from_ref(&yt), 443, false);
    assert!(results.iter().any(|r| !r.any_reset()) && server.received != yt);

    let mut engine = engine_with("fake_ttl_split", |_| {});
    let mut filter = DpiFilter::new(rule);
    let (results, server) = run_flow(&mut engine, &mut filter, std::slice::from_ref(&yt), 443, true);
    assert!(!results.iter().any(|r| r.any_reset()));
    assert_eq!(server.received, yt);
}

#[test]
fn every_preset_runs_and_preserves_the_stream_against_relevant_filter() {
    let yt = hello("www.youtube.com", YT_HELLO_SEED);
    let mut any_success = 0;
    for preset in autotune::presets() {
        let mut engine = engine_with(&preset.name, |_| {});
        // Reassembling filter: the harshest one.
        let mut filter = DpiFilter::new(FilterRule::default());
        let (results, server) = run_flow(&mut engine, &mut filter, std::slice::from_ref(&yt), 443, true);
        let bypassed = !results.iter().any(|r| r.any_reset());
        if bypassed {
            any_success += 1;
            // Whenever the connection was allowed, the server must have
            // received either the exact ClientHello (bypassed) or nothing at
            // all (dropped) — never a corrupted stream from our side.
            assert_eq!(server.received, yt, "preset {} corrupted the stream", preset.name);
        }
        // All emitted non-decoy packets must be checksum valid.
        for r in &results {
            for p in &r.emitted {
                if !packet_checksums_valid(p) {
                    assert!(r.emitted_bad_checksum, "preset {} emitted invalid packet without marking it", preset.name);
                }
            }
        }
    }
    assert!(any_success >= 1, "at least the decoy presets should bypass the simulated filter");
}
