//! Fuzz target: the ND reader, option decoders, validation and the monitor
//! must never panic, and bounded structures must stay within capacity.
//!
//! Input layout: byte 0 selects metadata variations, the rest is a stream
//! of messages, each prefixed by a one-octet length.
//!
//! Run later (not in the authoring phase): `cargo +nightly fuzz run observe_ndp`.
#![no_main]

use core::net::Ipv6Addr;

use embedded_sec_ndp_observation::{
    parse_ndp, validate, Findings, Ipv6Meta, MacAddr, NdOption, NdpMonitor, NdpMonitorConfig,
    NdpPolicy,
};
use libfuzzer_sys::fuzz_target;

const SOURCES: [Ipv6Addr; 4] = [
    Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 2),
    Ipv6Addr::new(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x0A),
    Ipv6Addr::UNSPECIFIED,
];
const DESTINATIONS: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 1, 0xFF00, 0x000A),
];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, mut rest)) = data.split_first() else {
        return;
    };

    // Whole input as one message: reader + decoders + validation.
    if let Ok(m) = parse_ndp(rest) {
        for o in m.options() {
            if let Ok(NdOption::Dnssl(d)) = o.decode() {
                let mut buf = [0_u8; 255];
                for name in d.names().flatten() {
                    assert!(name.write_dotted(&mut buf).is_ok());
                }
            }
        }
        let meta = Ipv6Meta::new(SOURCES[usize::from(selector) % 4], DESTINATIONS[0], 255);
        let _ = validate(&m, &meta, true);
    }

    // Stream of length-prefixed messages through a small monitor.
    let mut monitor: NdpMonitor<4, 2, 3, 2> = NdpMonitor::new(NdpMonitorConfig {
        neighbor_ttl_ms: 500,
        router_ttl_ms: 800,
        ..NdpMonitorConfig::DEFAULT
    });
    let policy = NdpPolicy {
        verify_checksum: selector & 0x80 != 0,
        ..NdpPolicy::DEFAULT
    };
    let mut findings: Findings<8> = Findings::new();
    let mut now_ms: u64 = 0;
    let mut i: usize = 0;
    while let Some((&len, tail)) = rest.split_first() {
        let n = usize::from(len).min(tail.len());
        let (msg, after) = tail.split_at(n);
        rest = after;
        i = i.wrapping_add(1);
        now_ms = now_ms.saturating_add(u64::from(len) * 7);
        let mut meta = Ipv6Meta::new(
            SOURCES[(usize::from(selector) + i) % 4],
            DESTINATIONS[i % 2],
            if selector & 0x40 != 0 && i % 3 == 0 { 64 } else { 255 },
        );
        if selector & 0x20 != 0 {
            meta = meta.with_link_source(MacAddr([0x02, 0, 0, 0, 0, len]));
        }
        let _ = monitor.observe(&policy, msg, &meta, now_ms, &mut findings);
        assert!(findings.len() <= 8);
        findings.clear();
    }
    assert!(monitor.neighbors().count() <= 4);
    assert!(monitor.routers().count() <= 2);
    assert!(monitor.prefixes().count() <= 3);
    assert!(monitor.dad_probes() <= 2);
    let _ = monitor.expire(now_ms.saturating_add(1_000_000));
});
