//! Teardown flood detection: thresholds, window rollover, suppression and
//! non-monotonic time.

mod common;

use common::*;
use embedded_sec_wifi_mgmt_anomaly::{
    ConfigError, DefaultDetector, Detector, DetectorConfig, FindingKind, FloodKey, FrameClass,
    Policy, ReasonCode, TeardownKind,
};

type Small = Detector<4, 4, 8, 8>;

/// Threshold 5 in a 1 000 ms window, group threshold 8 (not reached by
/// unicast frames), re-alert after 10 s.
fn small(realert_ms: u64) -> Small {
    let cfg = DetectorConfig::new()
        .with_flood(1_000, 5, 8)
        .with_realert_interval_ms(realert_ms);
    Small::new(cfg).unwrap()
}

fn flood_count(report: &embedded_sec_wifi_mgmt_anomaly::ObserveReport) -> Option<u16> {
    report.findings().find_map(|f| match f.kind {
        FindingKind::TeardownFlood {
            frames_in_window, ..
        } => Some(frames_in_window),
        _ => None,
    })
}

#[test]
fn threshold_capacity_is_validated() {
    assert_eq!(
        Small::new(DetectorConfig::new()).unwrap_err(),
        ConfigError::ThresholdExceedsCapacity {
            threshold: 10,
            capacity: 8
        }
    );
    assert!(DefaultDetector::new(DetectorConfig::new()).is_ok());
}

#[test]
fn below_at_and_over_threshold() {
    let mut d = small(0);
    let p = Policy::new();
    for (i, t) in [0u64, 100, 200, 300].into_iter().enumerate() {
        let r = d.observe(meta(t), &DEAUTH_UNICAST, &p).unwrap();
        assert_eq!(r.class(), FrameClass::Teardown(TeardownKind::Deauthentication));
        assert_eq!(flood_count(&r), None, "frame {i}");
    }
    // Fifth frame: exactly at threshold.
    let r = d.observe(meta(400), &DEAUTH_UNICAST, &p).unwrap();
    assert_eq!(flood_count(&r), Some(5));
    let f = r.findings().next().unwrap();
    assert_eq!(f.code(), "WMA-001");
    assert_eq!(f.at_ms, 400);
    assert_eq!(f.channel, 6);
    assert_eq!(f.rssi_dbm, -50);
    match f.kind {
        FindingKind::TeardownFlood {
            key,
            key_kind,
            window_ms,
            last_kind,
            last_reason,
            ..
        } => {
            assert_eq!(key, AP_MAC);
            assert_eq!(key_kind, FloodKey::Bssid);
            assert_eq!(window_ms, 1_000);
            assert_eq!(last_kind, TeardownKind::Deauthentication);
            assert_eq!(last_reason, Some(ReasonCode::Class3FromNonAssociated));
        }
        other => panic!("unexpected {other:?}"),
    }
    // Sixth frame: over threshold, reported again because re-alert is 0.
    let r = d.observe(meta(450), &DEAUTH_UNICAST, &p).unwrap();
    assert_eq!(flood_count(&r), Some(6));
}

#[test]
fn window_rollover_is_half_open() {
    let mut d = small(0);
    let p = Policy::new();
    for t in [0u64, 250, 500, 750] {
        assert_eq!(flood_count(&d.observe(meta(t), &DEAUTH_UNICAST, &p).unwrap()), None);
    }
    // At t = 1000 the frame from t = 0 has age 1000 == window: not counted.
    assert_eq!(flood_count(&d.observe(meta(1_000), &DEAUTH_UNICAST, &p).unwrap()), None);
    // At t = 1001: frames 250, 500, 750, 1000, 1001 are inside.
    assert_eq!(
        flood_count(&d.observe(meta(1_001), &DEAUTH_UNICAST, &p).unwrap()),
        Some(5)
    );
}

#[test]
fn disassociation_counts_toward_the_same_key() {
    let mut d = small(0);
    let p = Policy::new();
    for t in 0..4u64 {
        d.observe(meta(t), &DEAUTH_UNICAST, &p).unwrap();
    }
    // DISASSOC has A3 = AP as well.
    let r = d.observe(meta(4), &DISASSOC, &p).unwrap();
    let kind = r.findings().next().map(|f| f.kind);
    match kind {
        Some(FindingKind::TeardownFlood {
            last_kind,
            last_reason,
            frames_in_window,
            ..
        }) => {
            assert_eq!(last_kind, TeardownKind::Disassociation);
            assert_eq!(last_reason, Some(ReasonCode::DisassocLeaving));
            assert_eq!(frames_in_window, 5);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn realert_suppression() {
    let mut d = small(10_000);
    let p = Policy::new();
    for t in 0..5u64 {
        d.observe(meta(t), &DEAUTH_UNICAST, &p).unwrap();
    }
    assert_eq!(d.stats().findings, 1);
    // Still flooding, inside the re-alert interval: suppressed.
    let r = d.observe(meta(5), &DEAUTH_UNICAST, &p).unwrap();
    assert!(r.is_empty());
    assert_eq!(d.stats().findings_suppressed, 1);
    // 10 s after the alert (t = 4), a new burst alerts again.
    for t in 10_004..10_008u64 {
        assert!(d.observe(meta(t), &DEAUTH_UNICAST, &p).unwrap().is_empty());
    }
    let r = d.observe(meta(10_008), &DEAUTH_UNICAST, &p).unwrap();
    assert_eq!(flood_count(&r), Some(5));
}

#[test]
fn group_addressed_flood() {
    // Defaults: threshold 10, group threshold 3.
    let mut d = DefaultDetector::new(DetectorConfig::new()).unwrap();
    let p = Policy::new();
    assert!(d.observe(meta(0), &DEAUTH_BROADCAST, &p).unwrap().is_empty());
    assert!(d.observe(meta(10), &DEAUTH_BROADCAST, &p).unwrap().is_empty());
    let r = d.observe(meta(20), &DEAUTH_BROADCAST, &p).unwrap();
    assert_eq!(r.len(), 1);
    assert!(r.contains("WMA-002"));
    let kind = r.findings().next().map(|f| f.kind);
    match kind {
        Some(FindingKind::GroupTeardownFlood {
            key,
            frames_in_window,
            ..
        }) => {
            assert_eq!(key, AP_MAC);
            assert_eq!(frames_in_window, 3);
        }
        other => panic!("unexpected {other:?}"),
    }
    // Unicast deauths do not feed the group window.
    let mut d = DefaultDetector::new(DetectorConfig::new()).unwrap();
    for t in 0..3u64 {
        assert!(!d
            .observe(meta(t), &DEAUTH_UNICAST, &p)
            .unwrap()
            .contains("WMA-002"));
    }
}

#[test]
fn flood_key_bssid_vs_transmitter() {
    let p = Policy::new();
    // Five deauths with different transmitters but the same BSSID.
    let frames: [[u8; 26]; 5] = [
        patched(DEAUTH_UNICAST, 15, 0xa1),
        patched(DEAUTH_UNICAST, 15, 0xa2),
        patched(DEAUTH_UNICAST, 15, 0xa3),
        patched(DEAUTH_UNICAST, 15, 0xa4),
        patched(DEAUTH_UNICAST, 15, 0xa5),
    ];
    let mut by_bssid = small(0);
    let mut last = None;
    for (t, f) in frames.iter().enumerate() {
        last = Some(by_bssid.observe(meta(t as u64), f, &p).unwrap());
    }
    assert_eq!(flood_count(&last.unwrap()), Some(5));
    assert_eq!(by_bssid.flood_len(), 1);

    let cfg = DetectorConfig::new()
        .with_flood(1_000, 5, 8)
        .with_flood_key(FloodKey::Transmitter);
    let mut by_tx = Small::new(cfg).unwrap();
    for (t, f) in frames.iter().enumerate() {
        let r = by_tx.observe(meta(t as u64), f, &p).unwrap();
        assert_eq!(flood_count(&r), None);
    }
    // Capacity 4: the fifth transmitter evicted the least recently seen one.
    assert_eq!(by_tx.flood_len(), 4);
    assert_eq!(by_tx.stats().flood_evictions, 1);
}

#[test]
fn slightly_out_of_order_input_is_clamped() {
    let mut d = small(0);
    let p = Policy::new();
    let times = [1_000u64, 900, 950, 980, 990];
    let mut last = None;
    for t in times {
        last = Some(d.observe(meta(t), &DEAUTH_UNICAST, &p).unwrap());
    }
    let r = last.unwrap();
    assert_eq!(flood_count(&r), Some(5));
    assert_eq!(r.findings().next().unwrap().at_ms, 1_000);
    assert_eq!(d.stats().reordered, 4);
    assert_eq!(d.stats().clock_resets, 0);
    assert_eq!(d.now_ms(), Some(1_000));
}

#[test]
fn large_backward_jump_resets_flood_state() {
    let mut d = small(0);
    let p = Policy::new();
    for t in [5_000u64, 5_001, 5_002, 5_003] {
        d.observe(meta(t), &DEAUTH_UNICAST, &p).unwrap();
    }
    // Back by 4 900 ms > reorder tolerance (1 000): clock reset.
    let r = d.observe(meta(100), &DEAUTH_UNICAST, &p).unwrap();
    assert_eq!(flood_count(&r), None);
    assert_eq!(d.stats().clock_resets, 1);
    assert_eq!(d.now_ms(), Some(100));
    for t in [101u64, 102, 103] {
        assert_eq!(flood_count(&d.observe(meta(t), &DEAUTH_UNICAST, &p).unwrap()), None);
    }
    assert_eq!(
        flood_count(&d.observe(meta(104), &DEAUTH_UNICAST, &p).unwrap()),
        Some(5)
    );
}

#[test]
fn wraparound_of_a_32_bit_source_clock_resets() {
    // A caller deriving ms from a 32-bit microsecond counter sees it wrap
    // after 4_294_967 ms; the detector treats the jump as a reset.
    let mut d = small(0);
    let p = Policy::new();
    for t in [4_294_960u64, 4_294_962, 4_294_964, 4_294_966] {
        d.observe(meta(t), &DEAUTH_UNICAST, &p).unwrap();
    }
    let r = d.observe(meta(1), &DEAUTH_UNICAST, &p).unwrap();
    assert_eq!(flood_count(&r), None);
    assert_eq!(d.stats().clock_resets, 1);
}

#[test]
fn extreme_timestamps_do_not_overflow() {
    let mut d = small(0);
    let p = Policy::new();
    for t in [u64::MAX - 4, u64::MAX - 3, u64::MAX - 2, u64::MAX - 1] {
        d.observe(meta(t), &DEAUTH_UNICAST, &p).unwrap();
    }
    let r = d.observe(meta(u64::MAX), &DEAUTH_UNICAST, &p).unwrap();
    assert_eq!(flood_count(&r), Some(5));
    // Wrap to 0: reset, no panic.
    let r = d.observe(meta(0), &DEAUTH_UNICAST, &p).unwrap();
    assert_eq!(flood_count(&r), None);
    assert_eq!(d.stats().clock_resets, 1);
}

#[test]
fn history_capacity_caps_reported_count() {
    // W = 8, threshold 5, frames all at the same instant: the window holds at
    // most 8 timestamps, so frames_in_window saturates at 8.
    let mut d = small(0);
    let p = Policy::new();
    let mut last = None;
    for _ in 0..20 {
        last = Some(d.observe(meta(7), &DEAUTH_UNICAST, &p).unwrap());
    }
    assert_eq!(flood_count(&last.unwrap()), Some(8));
}

#[test]
fn protected_frames_still_count_toward_floods() {
    let mut d = small(0);
    let p = Policy::new();
    let mut last = None;
    for t in 0..5u64 {
        last = Some(d.observe(meta(t), &DEAUTH_PROTECTED, &p).unwrap());
    }
    match last.unwrap().findings().next().map(|f| f.kind) {
        Some(FindingKind::TeardownFlood { last_reason, .. }) => assert_eq!(last_reason, None),
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(d.stats().protected_teardown, 5);
}
