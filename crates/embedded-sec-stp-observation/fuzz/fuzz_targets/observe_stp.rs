//! Fuzz target: readers and monitor must not panic, tables stay within their
//! capacity, and one frame never overflows the recommended buffer.
//!
//! Input: octet 0 selects options; then a stream of records. Each record has a
//! length octet, a control octet and that many octets of data. Control bit 0
//! chooses between a whole frame and a bare BPDU; the rest is the time step.
//!
//! Run later (not in the authoring phase): `cargo +nightly fuzz run observe_stp`.
#![no_main]

use embedded_sec_stp_observation::{
    parse_bpdu, parse_frame, ExpectedBridge, Findings, MacAddr, ProtocolVariant, SegmentKind,
    StpMonitor, StpMonitorConfig, StpPolicy, TreeId, MAX_FINDINGS_PER_FRAME,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&options, mut rest)) = data.split_first() else {
        return;
    };
    let _ = parse_frame(rest);
    if let Ok(bpdu) = parse_bpdu(rest) {
        if let Some(mst) = bpdu.mst() {
            assert!(mst.mstis().count() <= usize::from(mst.declared_mstis));
        }
    }

    let list = [ExpectedBridge::new(MacAddr([2, 0, 0, 0, 0, 1]))];
    let policy = StpPolicy {
        segment: if options & 1 != 0 {
            SegmentKind::Edge { switch: None }
        } else {
            SegmentKind::Bridged
        },
        expected_roots: (options & 2 != 0).then_some(&list[..]),
        expected_bridges: (options & 4 != 0).then_some(&list[..]),
        expected_variant: (options & 16 != 0).then_some(ProtocolVariant::Mstp),
    };
    let mut monitor: StpMonitor<2, 3> = StpMonitor::new(StpMonitorConfig {
        repeat_ms: if options & 8 != 0 { 0 } else { 5_000 },
        stale_ms: 20_000,
        ..StpMonitorConfig::DEFAULT
    });
    let mut findings: Findings<MAX_FINDINGS_PER_FRAME> = Findings::new();
    let mut now_ms: u64 = 0;
    while let Some((&[length, control], tail)) = rest.split_first_chunk::<2>() {
        let (item, after) = tail.split_at(usize::from(length).min(tail.len()));
        rest = after;
        now_ms += u64::from(control >> 1) * 100;
        if control & 1 == 0 {
            monitor.observe_frame(&policy, item, now_ms, &mut findings);
        } else {
            let tree = TreeId::Vlan(u16::from(control >> 6));
            monitor.observe_bpdu(&policy, item, tree, None, now_ms, &mut findings);
        }
        assert_eq!(findings.dropped(), 0);
        findings.clear();
        monitor.poll(now_ms, &mut findings);
        findings.clear();
        assert!(monitor.trees().count() <= 2);
        assert!(monitor.bridges().count() <= 3);
    }
});
