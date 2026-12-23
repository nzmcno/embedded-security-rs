//! Property tests: no panic, bounds, and agreement of simple invariants.

mod common;

use common::*;
use embedded_sec_stp_observation::{
    parse_bpdu, parse_frame, BpduKind, ExpectedBridge, Findings, ProtocolVariant, SegmentKind,
    StpMonitor, StpMonitorConfig, StpPolicy, TreeId, MAX_FINDINGS_PER_FRAME,
};
use proptest::collection::vec;
use proptest::prelude::*;

/// Bytes that look like a BPDU more often than uniform input would.
fn bpdu_like() -> impl Strategy<Value = Vec<u8>> {
    (
        prop_oneof![Just(0_u8), Just(2), Just(3), Just(4), any::<u8>()],
        prop_oneof![Just(0_u8), Just(2), Just(0x80), any::<u8>()],
        vec(any::<u8>(), 0..200),
    )
        .prop_map(|(version, bpdu_type, rest)| {
            let mut v = vec![0, 0, version, bpdu_type];
            v.extend(rest);
            v
        })
}

fn frame_like() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        vec(any::<u8>(), 0..200),
        bpdu_like().prop_map(|b| standard_frame(&b)),
        (bpdu_like(), any::<Option<u16>>(), any::<Option<u16>>())
            .prop_map(|(b, tag, record)| pvst_frame(&b, tag, record)),
        (0..4_u8, 0..4_u8, any::<bool>()).prop_map(|(root, sender, tc)| {
            let spec = Spec::rst(bridge(0x1000, root), bridge(0x1000, sender));
            if tc { spec.with_tc().frame() } else { spec.frame() }
        }),
    ]
}

proptest! {
    #[test]
    fn parse_bpdu_never_panics(bytes in bpdu_like()) {
        if let Ok(b) = parse_bpdu(&bytes) {
            prop_assert!(b.trailing_octets <= bytes.len());
            prop_assert_eq!(b.sender().is_none(), b.kind() == BpduKind::TopologyChangeNotification);
            if let Some(m) = b.mst() {
                prop_assert!(m.mstis().count() <= usize::from(m.declared_mstis));
                prop_assert!(m.declared_mstis <= 64);
            }
        }
    }

    #[test]
    fn parse_frame_never_panics(bytes in frame_like()) {
        let _ = parse_frame(&bytes);
    }

    #[test]
    fn monitor_respects_its_bounds(
        steps in vec((frame_like(), 0_u64..20_000), 0..40),
        edge in any::<bool>(),
        repeat_ms in prop_oneof![Just(0_u64), Just(10_000)],
        tc_burst_count in any::<u8>(),
    ) {
        let list = [ExpectedBridge::new(mac(1))];
        let policy = StpPolicy {
            segment: if edge { SegmentKind::Edge { switch: None } } else { SegmentKind::Bridged },
            expected_roots: Some(&list),
            expected_bridges: Some(&list),
            expected_variant: Some(ProtocolVariant::Mstp),
        };
        let mut m: StpMonitor<2, 3> = StpMonitor::new(StpMonitorConfig {
            repeat_ms,
            stale_ms: 50_000,
            tc_burst_count,
            ..StpMonitorConfig::DEFAULT
        });
        let mut out: Findings<MAX_FINDINGS_PER_FRAME> = Findings::new();
        let mut now_ms = 0;
        for (frame, pause_ms) in steps {
            now_ms += pause_ms;
            m.observe_frame(&policy, &frame, now_ms, &mut out);
            prop_assert_eq!(out.dropped(), 0);
            out.clear();
            m.poll(now_ms, &mut out);
            prop_assert!(out.len() <= 2);
            out.clear();
            let trees: Vec<TreeId> = m.trees().map(|t| t.tree).collect();
            for (i, t) in trees.iter().enumerate() {
                prop_assert!(!trees[i + 1..].contains(t));
            }
            let bridges: Vec<_> = m.bridges().map(|b| (b.tree, b.id.mac)).collect();
            for (i, b) in bridges.iter().enumerate() {
                prop_assert!(!bridges[i + 1..].contains(b));
            }
        }
    }
}
