//! Fuzz target: ARP parsers and the monitor must never panic, and bounded
//! structures must stay within their capacities.
//!
//! Run later (not in the authoring phase): `cargo +nightly fuzz run parse_arp`.
#![no_main]

use embedded_sec_arp_observation::{
    parse_arp, parse_ethernet_arp, ArpMonitor, ArpMonitorConfig, Findings, ARP_PACKET_LEN,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Raw ARP parser: on success the input held at least one full packet and
    // re-serialising yields the same 28 bytes.
    if let Ok(packet) = parse_arp(data) {
        assert!(data.len() >= ARP_PACKET_LEN);
        assert_eq!(Some(&packet.to_bytes()[..]), data.get(..ARP_PACKET_LEN));
    }

    // Treat the input as a stream of frames of at most 64 bytes each and
    // feed every parsable frame to a small monitor.
    let mut monitor: ArpMonitor<8, 4> = ArpMonitor::new(ArpMonitorConfig {
        track_requests: true,
        binding_ttl_ms: 500,
        ..ArpMonitorConfig::DEFAULT
    });
    let mut findings: Findings<8> = Findings::new();
    let mut now_ms: u64 = 0;
    for chunk in data.chunks(64) {
        now_ms = now_ms.saturating_add(100);
        if let Ok(frame) = parse_ethernet_arp(chunk) {
            monitor.observe_frame(&frame, now_ms, &mut findings);
            assert!(findings.len() <= 8);
            findings.clear();
        }
    }
    assert!(monitor.bindings().count() <= 8);
});
