//! Per-BSSID beacon anomalies (WMA-020..023).

mod common;

use common::*;
use embedded_sec_wifi_mgmt_anomaly::{
    DefaultDetector, DetectorConfig, FindingKind, ObserveReport, Policy, SecurityClass,
};

fn detector(cfg: DetectorConfig) -> DefaultDetector {
    DefaultDetector::new(cfg).unwrap()
}

fn codes(r: &ObserveReport) -> std::vec::Vec<&'static str> {
    r.findings().map(|f| f.code()).collect()
}

#[test]
fn first_sighting_has_no_history_findings() {
    let mut d = detector(DetectorConfig::new());
    let r = d.observe(meta(0), &BEACON_RSN_PMF, &Policy::new()).unwrap();
    assert!(r.is_empty());
    let s = d.bss_state(&AP_MAC).unwrap();
    assert_eq!(s.tsf, 1_000_000);
    assert_eq!(s.beacon_interval, 100);
    assert_eq!(s.ds_channel, Some(6));
    assert_eq!(s.security, SecurityClass::Rsn);
    assert!(s.mfpr);
    assert_eq!(s.first_seen_ms, 0);
}

#[test]
fn increasing_tsf_is_normal() {
    let mut d = detector(DetectorConfig::new());
    let p = Policy::new();
    for (i, tsf) in [1_000_000u64, 1_102_400, 1_204_800].into_iter().enumerate() {
        let r = d.observe(meta(i as u64 * 100), &with_tsf(BEACON_RSN_PMF, tsf), &p).unwrap();
        assert!(r.is_empty());
    }
}

#[test]
fn tsf_regression_beyond_tolerance() {
    let p = Policy::new();
    // Tolerance 0: any decrease is flagged.
    let mut d = detector(DetectorConfig::new());
    d.observe(meta(0), &BEACON_RSN_PMF, &p).unwrap();
    let r = d.observe(meta(100), &with_tsf(BEACON_RSN_PMF, 900_000), &p).unwrap();
    assert_eq!(codes(&r), ["WMA-020"]);
    let kind = r.findings().next().map(|f| f.kind);
    match kind {
        Some(FindingKind::TsfRegression {
            bssid,
            previous_tsf,
            current_tsf,
        }) => {
            assert_eq!(bssid, AP_MAC);
            assert_eq!(previous_tsf, 1_000_000);
            assert_eq!(current_tsf, 900_000);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(d.bss_state(&AP_MAC).unwrap().tsf_regressions, 1);
    assert_eq!(d.bss_state(&AP_MAC).unwrap().tsf, 900_000);
}

#[test]
fn tsf_regression_tolerance_boundary() {
    let p = Policy::new();
    // Drop of exactly 100_000 us with tolerance 100_000: 900_000 + 100_000 is
    // not < 1_000_000, so not flagged.
    let mut d = detector(DetectorConfig::new().with_tsf_tolerance_us(100_000));
    d.observe(meta(0), &BEACON_RSN_PMF, &p).unwrap();
    assert!(d
        .observe(meta(100), &with_tsf(BEACON_RSN_PMF, 900_000), &p)
        .unwrap()
        .is_empty());
    // Tolerance one less: flagged.
    let mut d = detector(DetectorConfig::new().with_tsf_tolerance_us(99_999));
    d.observe(meta(0), &BEACON_RSN_PMF, &p).unwrap();
    assert_eq!(
        codes(&d.observe(meta(100), &with_tsf(BEACON_RSN_PMF, 900_000), &p).unwrap()),
        ["WMA-020"]
    );
    // Huge tolerance saturates instead of overflowing.
    let mut d = detector(DetectorConfig::new().with_tsf_tolerance_us(u64::MAX));
    d.observe(meta(0), &with_tsf(BEACON_RSN_PMF, u64::MAX), &p).unwrap();
    assert!(d
        .observe(meta(100), &with_tsf(BEACON_RSN_PMF, 0), &p)
        .unwrap()
        .is_empty());
}

#[test]
fn interleaved_spoofed_beacons_count_regressions_but_alert_once() {
    // Two transmitters with the same BSSID and different TSF clocks alternate;
    // every second beacon regresses. Re-alert 10 s: one finding.
    let p = Policy::new();
    let mut d = detector(DetectorConfig::new());
    let real = with_tsf(BEACON_RSN_PMF, 50_000_000);
    let fake = with_tsf(BEACON_RSN_PMF, 1_000);
    let mut alerts = 0;
    for i in 0..10u64 {
        let frame = if i % 2 == 0 { &real } else { &fake };
        let r = d.observe(meta(i * 100), frame, &p).unwrap();
        alerts += r.findings().filter(|f| f.code() == "WMA-020").count();
    }
    assert_eq!(alerts, 1);
    assert_eq!(d.bss_state(&AP_MAC).unwrap().tsf_regressions, 5);
}

#[test]
fn ds_channel_mismatch_and_tolerance() {
    let p = Policy::new();
    let mut d = detector(DetectorConfig::new());
    let r = d.observe(meta_ch(0, 1), &BEACON_RSN_PMF, &p).unwrap();
    assert_eq!(codes(&r), ["WMA-021"]);
    let kind = r.findings().next().map(|f| f.kind);
    match kind {
        Some(FindingKind::DsChannelMismatch {
            ds_channel,
            rx_channel,
            ..
        }) => {
            assert_eq!(ds_channel, 6);
            assert_eq!(rx_channel, 1);
        }
        other => panic!("unexpected {other:?}"),
    }
    // |6 - 1| = 5: tolerance 5 accepts it, 4 does not.
    let mut d = detector(DetectorConfig::new().with_ds_channel_tolerance(5));
    assert!(d.observe(meta_ch(0, 1), &BEACON_RSN_PMF, &p).unwrap().is_empty());
    let mut d = detector(DetectorConfig::new().with_ds_channel_tolerance(4));
    assert_eq!(
        codes(&d.observe(meta_ch(0, 1), &BEACON_RSN_PMF, &p).unwrap()),
        ["WMA-021"]
    );
    // Unknown reception channel: no comparison.
    let mut d = detector(DetectorConfig::new());
    assert!(d.observe(meta_ch(0, 0), &BEACON_RSN_PMF, &p).unwrap().is_empty());
}

#[test]
fn beacon_interval_change() {
    let p = Policy::new();
    let mut d = detector(DetectorConfig::new());
    d.observe(meta(0), &BEACON_RSN_PMF, &p).unwrap();
    let changed = patched(BEACON_RSN_PMF, OFF_BEACON_INTERVAL, 200);
    let r = d.observe(meta(100), &changed, &p).unwrap();
    assert_eq!(codes(&r), ["WMA-022"]);
    let kind = r.findings().next().map(|f| f.kind);
    match kind {
        Some(FindingKind::BeaconIntervalChanged {
            previous, current, ..
        }) => {
            assert_eq!(previous, 100);
            assert_eq!(current, 200);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn security_change_for_same_bssid() {
    let p = Policy::new();
    let mut d = detector(DetectorConfig::new());
    d.observe(meta(0), &BEACON_RSN_PMF, &p).unwrap();
    let r = d.observe(meta(100), &BEACON_OPEN, &p).unwrap();
    assert_eq!(codes(&r), ["WMA-023"]);
    let kind = r.findings().next().map(|f| f.kind);
    match kind {
        Some(FindingKind::SecurityChanged {
            previous, current, ..
        }) => {
            assert_eq!(previous, SecurityClass::Rsn);
            assert_eq!(current, SecurityClass::Open);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(!d.bss_state(&AP_MAC).unwrap().mfpr);
}

#[test]
fn several_anomalies_in_one_beacon() {
    let p = Policy::new();
    let mut d = detector(DetectorConfig::new());
    d.observe(meta(0), &BEACON_RSN_PMF, &p).unwrap();
    // Open, interval 200, TSF regressed, received on channel 11 while DS says 6.
    let frame = patched(with_tsf(BEACON_OPEN, 10), OFF_BEACON_INTERVAL, 200);
    let r = d.observe(meta_ch(100, 11), &frame, &p).unwrap();
    assert_eq!(codes(&r), ["WMA-021", "WMA-020", "WMA-022", "WMA-023"]);
    assert_eq!(r.dropped(), 0);
}

#[test]
fn realert_after_interval() {
    let p = Policy::new();
    let mut d = detector(DetectorConfig::new().with_realert_interval_ms(1_000));
    assert_eq!(codes(&d.observe(meta_ch(0, 1), &BEACON_RSN_PMF, &p).unwrap()), ["WMA-021"]);
    assert!(d.observe(meta_ch(500, 1), &BEACON_RSN_PMF, &p).unwrap().is_empty());
    assert!(d.observe(meta_ch(999, 1), &BEACON_RSN_PMF, &p).unwrap().is_empty());
    assert_eq!(
        codes(&d.observe(meta_ch(1_000, 1), &BEACON_RSN_PMF, &p).unwrap()),
        ["WMA-021"]
    );
    assert_eq!(d.stats().findings_suppressed, 2);
}
