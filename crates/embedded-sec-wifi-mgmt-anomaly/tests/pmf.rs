//! Unprotected teardown frames in PMF-required BSSs (WMA-003).
//!
//! Background (cited in docs/design.md): with PMF required, individually
//! addressed Deauthentication/Disassociation must be CCMP-protected (Protected
//! bit set) and group-addressed ones carry a Management MIC element (BIP);
//! stations discard unprotected ones (Schepers, Ranganathan, Vanhoef,
//! WiSec 2022, Table 1).

mod common;

use common::*;
use embedded_sec_wifi_mgmt_anomaly::{
    DefaultDetector, DetectorConfig, FindingKind, KnownNetwork, MacAddr, ObserveReport, PmfSource,
    Policy, ReasonCode, SecurityClass, TeardownKind,
};

fn detector() -> DefaultDetector {
    DefaultDetector::new(DetectorConfig::new()).unwrap()
}

fn unprotected(report: &ObserveReport) -> Option<FindingKind> {
    report
        .findings()
        .map(|f| f.kind)
        .find(|k| matches!(k, FindingKind::UnprotectedTeardown { .. }))
}

static PMF_AP: [MacAddr; 1] = [AP_MAC];

#[test]
fn configured_bssid_unicast_unprotected() {
    let p = Policy::new().with_pmf_required_bssids(&PMF_AP);
    let mut d = detector();
    let r = d.observe(meta(0), &DEAUTH_UNICAST, &p).unwrap();
    match unprotected(&r) {
        Some(FindingKind::UnprotectedTeardown {
            bssid,
            transmitter,
            receiver,
            kind,
            reason,
            group_addressed,
            pmf_source,
        }) => {
            assert_eq!(bssid, AP_MAC);
            assert_eq!(transmitter, AP_MAC);
            assert_eq!(receiver, STA_MAC);
            assert_eq!(kind, TeardownKind::Deauthentication);
            assert_eq!(reason, Some(ReasonCode::Class3FromNonAssociated));
            assert!(!group_addressed);
            assert_eq!(pmf_source, PmfSource::Configured);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(r.findings().next().unwrap().code(), "WMA-003");
}

#[test]
fn protected_unicast_is_not_flagged() {
    let p = Policy::new().with_pmf_required_bssids(&PMF_AP);
    let mut d = detector();
    let r = d.observe(meta(0), &DEAUTH_PROTECTED, &p).unwrap();
    assert!(r.is_empty());
}

#[test]
fn unicast_with_mmie_but_no_protected_bit_is_flagged() {
    // A Management MIC element does not protect an individually addressed frame.
    let frame = with_addr(DEAUTH_BROADCAST_MMIE, OFF_ADDR1, STA);
    let p = Policy::new().with_pmf_required_bssids(&PMF_AP);
    let mut d = detector();
    let r = d.observe(meta(0), &frame, &p).unwrap();
    assert!(unprotected(&r).is_some());
}

#[test]
fn group_addressed_with_and_without_mmie() {
    let p = Policy::new().with_pmf_required_bssids(&PMF_AP);
    let mut d = detector();
    let r = d.observe(meta(0), &DEAUTH_BROADCAST, &p).unwrap();
    match unprotected(&r) {
        Some(FindingKind::UnprotectedTeardown {
            group_addressed, ..
        }) => assert!(group_addressed),
        other => panic!("unexpected {other:?}"),
    }
    let mut d = detector();
    let r = d.observe(meta(0), &DEAUTH_BROADCAST_MMIE, &p).unwrap();
    assert!(unprotected(&r).is_none());
}

#[test]
fn advertised_mfpr_makes_bss_pmf_required() {
    let p = Policy::new();
    let mut d = detector();
    // Before any beacon: nothing is known about PMF.
    assert!(unprotected(&d.observe(meta(0), &DISASSOC, &p).unwrap()).is_none());
    // Beacon advertising MFPR.
    d.observe(meta(10), &BEACON_RSN_PMF, &p).unwrap();
    assert!(d.bss_state(&AP_MAC).unwrap().mfpr);
    match unprotected(&d.observe(meta(20), &DISASSOC, &p).unwrap()) {
        Some(FindingKind::UnprotectedTeardown {
            pmf_source,
            kind,
            transmitter,
            ..
        }) => {
            assert_eq!(pmf_source, PmfSource::Advertised);
            assert_eq!(kind, TeardownKind::Disassociation);
            assert_eq!(transmitter, STA_MAC);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn mfpc_only_is_not_pmf_required() {
    let p = Policy::new();
    let mut d = detector();
    let beacon = patched(BEACON_RSN_PMF, OFF_RSN_CAPS, 0x80); // MFPC only
    d.observe(meta(0), &beacon, &p).unwrap();
    assert!(!d.bss_state(&AP_MAC).unwrap().mfpr);
    assert!(unprotected(&d.observe(meta(1), &DEAUTH_UNICAST, &p).unwrap()).is_none());
}

#[test]
fn known_network_declares_pmf() {
    static NETS: [KnownNetwork<'static>; 1] = [KnownNetwork::new(b"lab-net", SecurityClass::Rsn)
        .with_bssids(&PMF_AP)
        .with_pmf_required(true)];
    let p = Policy::new().with_networks(&NETS);
    let mut d = detector();
    match unprotected(&d.observe(meta(0), &DEAUTH_UNICAST, &p).unwrap()) {
        Some(FindingKind::UnprotectedTeardown { pmf_source, .. }) => {
            assert_eq!(pmf_source, PmfSource::KnownNetwork);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn non_pmf_bss_is_not_flagged() {
    let other = [ROGUE_MAC];
    let p = Policy::new().with_pmf_required_bssids(&other);
    let mut d = detector();
    assert!(d.observe(meta(0), &DEAUTH_UNICAST, &p).unwrap().is_empty());
}

#[test]
fn repeated_unprotected_frames_are_suppressed_then_realerted() {
    let p = Policy::new().with_pmf_required_bssids(&PMF_AP);
    // Default re-alert interval 10 s.
    let mut d = detector();
    assert!(unprotected(&d.observe(meta(0), &DEAUTH_UNICAST, &p).unwrap()).is_some());
    assert!(unprotected(&d.observe(meta(1), &DEAUTH_UNICAST, &p).unwrap()).is_none());
    assert_eq!(d.stats().findings_suppressed, 1);
    assert!(unprotected(&d.observe(meta(10_000), &DEAUTH_UNICAST, &p).unwrap()).is_some());

    // Re-alert 0: every frame is reported.
    let cfg = DetectorConfig::new().with_realert_interval_ms(0);
    let mut d = DefaultDetector::new(cfg).unwrap();
    for t in 0..3u64 {
        assert!(unprotected(&d.observe(meta(t), &DEAUTH_UNICAST, &p).unwrap()).is_some());
    }
}

#[test]
fn state_mismatch_reasons_are_visible_for_triage() {
    // Reasons 6/7 are commonly sent by a peer that lost its state; the finding
    // carries the reason so an operator can triage.
    let p = Policy::new().with_pmf_required_bssids(&PMF_AP);
    let mut d = detector();
    match unprotected(&d.observe(meta(0), &DEAUTH_UNICAST, &p).unwrap()) {
        Some(FindingKind::UnprotectedTeardown {
            reason: Some(reason),
            ..
        }) => assert!(reason.is_state_mismatch()),
        other => panic!("unexpected {other:?}"),
    }
}
