//! Evil-twin / rogue-AP indicators against a caller allowlist (WMA-010..013).

mod common;

use common::*;
use embedded_sec_wifi_mgmt_anomaly::{
    ChannelSet, DefaultDetector, DetectorConfig, FindingKind, KnownNetwork, MacAddr, ObserveReport,
    Policy, SecurityClass,
};

static LAB_APS: [MacAddr; 1] = [AP_MAC];
static UNRELATED_APS: [MacAddr; 1] = [MacAddr::new([0x02, 0, 0, 0, 0, 0x77])];

/// Index 0 is an unrelated network so that `network_index == 1` is checked.
static NETS: [KnownNetwork<'static>; 2] = [
    KnownNetwork::new(b"lab-guest", SecurityClass::Open).with_bssids(&UNRELATED_APS),
    KnownNetwork::new(b"lab-net", SecurityClass::Rsn)
        .with_bssids(&LAB_APS)
        .with_channels(ChannelSet::from_channels(&[6]))
        .with_pmf_required(true),
];

fn detector() -> DefaultDetector {
    DefaultDetector::new(DetectorConfig::new()).unwrap()
}

fn codes(r: &ObserveReport) -> std::vec::Vec<&'static str> {
    r.findings().map(|f| f.code()).collect()
}

#[test]
fn legitimate_beacon_is_clean() {
    let p = Policy::new().with_networks(&NETS);
    let mut d = detector();
    let r = d.observe(meta(0), &BEACON_RSN_PMF, &p).unwrap();
    assert!(r.is_empty(), "{:?}", codes(&r));
}

#[test]
fn unlisted_bssid_is_rogue() {
    let p = Policy::new().with_networks(&NETS);
    let mut d = detector();
    let frame = with_bssid(BEACON_RSN_PMF, ROGUE);
    let r = d.observe(meta(0), &frame, &p).unwrap();
    assert_eq!(codes(&r), ["WMA-010"]);
    let kind = r.findings().next().map(|f| f.kind);
    match kind {
        Some(FindingKind::RogueBssid {
            bssid,
            network_index,
        }) => {
            assert_eq!(bssid, ROGUE_MAC);
            assert_eq!(network_index, 1);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn open_twin_of_rsn_network() {
    let p = Policy::new().with_networks(&NETS);
    let mut d = detector();
    let frame = with_bssid(BEACON_OPEN, ROGUE);
    let r = d.observe(meta(0), &frame, &p).unwrap();
    assert_eq!(codes(&r), ["WMA-010", "WMA-011"]);
    let kind = r.findings().nth(1).map(|f| f.kind);
    match kind {
        Some(FindingKind::SecurityMismatch {
            expected, observed, ..
        }) => {
            assert_eq!(expected, SecurityClass::Rsn);
            assert_eq!(observed, SecurityClass::Open);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn privacy_without_rsn_is_a_mismatch() {
    let p = Policy::new().with_networks(&NETS);
    let mut d = detector();
    let frame = patched(BEACON_OPEN, OFF_CAPABILITY, 0x11); // ESS | Privacy, no RSN
    let r = d.observe(meta(0), &frame, &p).unwrap();
    let kind = r.findings().next().map(|f| f.kind);
    match kind {
        Some(FindingKind::SecurityMismatch { observed, .. }) => {
            assert_eq!(observed, SecurityClass::PrivacyWithoutRsn);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn channel_outside_expected_set() {
    let p = Policy::new().with_networks(&NETS);
    let mut d = detector();
    // DS channel 11, received on 11: only the allowlist channel check fires.
    let frame = patched(BEACON_RSN_PMF, OFF_DS_CHANNEL, 11);
    let r = d.observe(meta_ch(0, 11), &frame, &p).unwrap();
    assert_eq!(codes(&r), ["WMA-012"]);
    let kind = r.findings().next().map(|f| f.kind);
    match kind {
        Some(FindingKind::UnexpectedChannel { channel, .. }) => assert_eq!(channel, 11),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn reception_channel_used_without_ds_element() {
    static OPEN_NETS: [KnownNetwork<'static>; 1] =
        [KnownNetwork::new(b"lab-net", SecurityClass::Open)
            .with_channels(ChannelSet::from_channels(&[6]))];
    let p = Policy::new().with_networks(&OPEN_NETS);
    let mut d = detector();
    let r = d.observe(meta_ch(0, 1), &BEACON_OPEN[..45], &p).unwrap();
    let kind = r.findings().next().map(|f| f.kind);
    match kind {
        Some(FindingKind::UnexpectedChannel { channel, .. }) => assert_eq!(channel, 1),
        other => panic!("unexpected {other:?}"),
    }
    // Unknown reception channel (0) and no DS element: channel check skipped.
    let mut d = detector();
    let r = d.observe(meta_ch(0, 0), &BEACON_OPEN[..45], &p).unwrap();
    assert!(r.is_empty());
}

#[test]
fn pmf_required_network_without_mfpr() {
    let p = Policy::new().with_networks(&NETS);
    let mut d = detector();
    let frame = patched(BEACON_RSN_PMF, OFF_RSN_CAPS, 0x80); // MFPC only
    let r = d.observe(meta(0), &frame, &p).unwrap();
    assert_eq!(codes(&r), ["WMA-013"]);
}

#[test]
fn empty_bssid_list_skips_rogue_check() {
    static ANY_BSSID: [KnownNetwork<'static>; 1] =
        [KnownNetwork::new(b"lab-net", SecurityClass::Rsn)];
    let p = Policy::new().with_networks(&ANY_BSSID);
    let mut d = detector();
    let r = d.observe(meta(0), &with_bssid(BEACON_RSN_PMF, ROGUE), &p).unwrap();
    assert!(r.is_empty());
}

#[test]
fn hidden_or_unknown_ssid_never_matches() {
    static ZERO_SSID: [KnownNetwork<'static>; 1] =
        [KnownNetwork::new(&[0; 7], SecurityClass::Open).with_bssids(&UNRELATED_APS)];
    let p = Policy::new().with_networks(&ZERO_SSID);
    let mut d = detector();
    // Zero the 7 SSID octets: a "hidden" beacon.
    let mut frame = BEACON_RSN_PMF;
    frame[OFF_SSID_BODY..OFF_SSID_BODY + 7].fill(0);
    assert!(d.observe(meta(0), &frame, &p).unwrap().is_empty());

    // Different SSID than any allowlisted one.
    let p = Policy::new().with_networks(&NETS);
    let mut d = detector();
    let frame = patched(BEACON_RSN_PMF, OFF_SSID_BODY, b'x'); // "xab-net"
    assert!(d.observe(meta(0), &frame, &p).unwrap().is_empty());
}

#[test]
fn findings_are_suppressed_per_bss_and_kind() {
    let p = Policy::new().with_networks(&NETS);
    let mut d = detector(); // re-alert 10 s
    let frame = with_bssid(BEACON_RSN_PMF, ROGUE);
    assert_eq!(codes(&d.observe(meta(0), &frame, &p).unwrap()), ["WMA-010"]);
    assert!(d.observe(meta(100), &frame, &p).unwrap().is_empty());
    assert_eq!(d.stats().findings_suppressed, 1);
    assert_eq!(codes(&d.observe(meta(10_000), &frame, &p).unwrap()), ["WMA-010"]);
}

#[test]
fn probe_responses_are_checked_too() {
    let p = Policy::new().with_networks(&NETS);
    let mut d = detector();
    let frame = patched(with_bssid(BEACON_RSN_PMF, ROGUE), 0, 0x50);
    assert_eq!(codes(&d.observe(meta(0), &frame, &p).unwrap()), ["WMA-010"]);
}
