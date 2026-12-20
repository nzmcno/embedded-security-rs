//! Table capacity, eviction, expiry, counters and reason statistics.

mod common;

use common::*;
use embedded_sec_wifi_mgmt_anomaly::{
    DefaultDetector, Detector, DetectorConfig, Field, FrameClass, MacAddr, ParseError, Policy,
};

fn mac(last: u8) -> [u8; 6] {
    [0x02, 0x00, 0x00, 0x00, 0x00, last]
}

#[test]
fn bss_eviction_is_least_recently_seen() {
    let p = Policy::new();
    let mut d: Detector<2, 1, 16, 4> = Detector::new(DetectorConfig::new()).unwrap();
    d.observe(meta(0), &with_bssid(BEACON_RSN_PMF, mac(0x0a)), &p).unwrap();
    d.observe(meta(10), &with_bssid(BEACON_RSN_PMF, mac(0x0b)), &p).unwrap();
    // Refresh 0x0a so that 0x0b becomes the least recently seen.
    d.observe(meta(20), &with_bssid(BEACON_RSN_PMF, mac(0x0a)), &p).unwrap();
    d.observe(meta(30), &with_bssid(BEACON_RSN_PMF, mac(0x0c)), &p).unwrap();
    assert_eq!(d.bss_len(), 2);
    assert_eq!(d.stats().bss_evictions, 1);
    assert!(d.bss_state(&MacAddr::new(mac(0x0b))).is_none());
    assert!(d.bss_state(&MacAddr::new(mac(0x0a))).is_some());
    assert!(d.bss_state(&MacAddr::new(mac(0x0c))).is_some());
}

#[test]
fn bss_eviction_tie_breaks_on_smallest_address() {
    let p = Policy::new();
    let mut d: Detector<2, 1, 16, 4> = Detector::new(DetectorConfig::new()).unwrap();
    // Inserted in descending address order at the same time.
    d.observe(meta(5), &with_bssid(BEACON_RSN_PMF, mac(0x0b)), &p).unwrap();
    d.observe(meta(5), &with_bssid(BEACON_RSN_PMF, mac(0x0a)), &p).unwrap();
    d.observe(meta(6), &with_bssid(BEACON_RSN_PMF, mac(0x0c)), &p).unwrap();
    assert!(d.bss_state(&MacAddr::new(mac(0x0a))).is_none());
    assert!(d.bss_state(&MacAddr::new(mac(0x0b))).is_some());
}

#[test]
fn eviction_loses_tsf_baseline() {
    // Documented limitation: after eviction, history-based checks restart.
    let p = Policy::new();
    let mut d: Detector<1, 1, 16, 4> = Detector::new(DetectorConfig::new()).unwrap();
    d.observe(meta(0), &BEACON_RSN_PMF, &p).unwrap();
    d.observe(meta(1), &with_bssid(BEACON_RSN_PMF, mac(0x0b)), &p).unwrap();
    let r = d.observe(meta(2), &with_tsf(BEACON_RSN_PMF, 1), &p).unwrap();
    assert!(r.is_empty());
    assert_eq!(d.stats().bss_evictions, 2);
}

#[test]
fn expiry_boundary() {
    let p = Policy::new();
    let cfg = DetectorConfig::new().with_idle_timeout_ms(1_000);
    let mut d = DefaultDetector::new(cfg).unwrap();
    d.observe(meta(0), &with_bssid(BEACON_RSN_PMF, mac(0x0a)), &p).unwrap();
    d.observe(meta(500), &with_bssid(BEACON_RSN_PMF, mac(0x0b)), &p).unwrap();
    d.observe(meta(500), &DEAUTH_UNICAST, &p).unwrap(); // flood entry for AP
    assert_eq!(d.bss_len(), 2);
    assert_eq!(d.flood_len(), 1);
    assert_eq!(d.expire(999), 0);
    assert_eq!(d.expire(1_000), 1); // 0x0a: 1000 - 0 >= 1000
    assert_eq!(d.bss_len(), 1);
    assert_eq!(d.expire(1_499), 0);
    assert_eq!(d.expire(1_500), 2); // 0x0b and the flood entry
    assert_eq!(d.bss_len(), 0);
    assert_eq!(d.flood_len(), 0);
    // Expiry does not move the detector clock.
    assert_eq!(d.now_ms(), Some(500));
}

#[test]
fn zero_capacity_tables() {
    let cfg = DetectorConfig::new().with_flood(1_000, 1, 1);
    let mut d: Detector<0, 0, 1, 0> = Detector::new(cfg).unwrap();
    let pmf = [AP_MAC];
    let p = Policy::new().with_pmf_required_bssids(&pmf);
    // No flood table: only the (unsuppressed) PMF finding.
    for t in 0..3u64 {
        let r = d.observe(meta(t), &DEAUTH_BROADCAST, &p).unwrap();
        assert_eq!(r.len(), 1);
        assert!(r.contains("WMA-003"));
    }
    // No BSS table: stateless findings every time, nothing stored.
    for t in 3..5u64 {
        let r = d.observe(meta_ch(t, 1), &BEACON_RSN_PMF, &p).unwrap();
        assert!(r.contains("WMA-021"));
    }
    assert_eq!(d.bss_len(), 0);
    assert_eq!(d.flood_len(), 0);
    assert!(d.reason_stats().as_slice().is_empty());
    assert_eq!(d.reason_stats().overflow(), 3);
}

#[test]
fn reason_statistics() {
    let p = Policy::new();
    let mut d = DefaultDetector::new(DetectorConfig::new()).unwrap();
    d.observe(meta(0), &DEAUTH_UNICAST, &p).unwrap(); // deauth 7
    d.observe(meta(1), &DEAUTH_UNICAST, &p).unwrap(); // deauth 7
    d.observe(meta(2), &DISASSOC, &p).unwrap(); // disassoc 8
    d.observe(meta(3), &DEAUTH_BROADCAST, &p).unwrap(); // deauth 3
    d.observe(meta(4), &DEAUTH_PROTECTED, &p).unwrap(); // encrypted
    let rs = d.reason_stats();
    let codes: std::vec::Vec<u16> = rs.as_slice().iter().map(|c| c.code).collect();
    assert_eq!(codes, [3, 7, 8]);
    assert_eq!(rs.get(7).unwrap().deauthentication, 2);
    assert_eq!(rs.get(8).unwrap().disassociation, 1);
    assert_eq!(rs.get(3).unwrap().total(), 1);
    assert_eq!(rs.encrypted(), 1);
    let s = d.stats();
    assert_eq!(s.deauthentication, 4);
    assert_eq!(s.disassociation, 1);
    assert_eq!(s.protected_teardown, 1);
}

#[test]
fn counters_for_rejected_and_unanalysed_frames() {
    let p = Policy::new();
    let mut d = DefaultDetector::new(DetectorConfig::new()).unwrap();
    assert_eq!(
        d.observe(meta(0), &DEAUTH_UNICAST[..10], &p).unwrap_err(),
        ParseError::Truncated {
            field: Field::Address2
        }
    );
    assert_eq!(
        d.observe(meta(0), &DEAUTH_UNICAST[..25], &p).unwrap_err(),
        ParseError::Truncated {
            field: Field::ReasonCode
        }
    );
    assert_eq!(
        d.observe(meta(0), &DATA_NULL, &p).unwrap_err(),
        ParseError::NotManagement { frame_type: 2 }
    );
    // Errors do not start the clock.
    assert_eq!(d.now_ms(), None);
    let r = d.observe(meta(1), &ACTION, &p).unwrap();
    assert_eq!(r.class(), FrameClass::Other);
    let r = d.observe(meta(2), &RESERVED_SUBTYPE_7, &p).unwrap();
    assert_eq!(r.class(), FrameClass::Other);
    let r = d.observe(meta(3), &patched(ACTION, 1, 0x40), &p).unwrap();
    assert_eq!(r.class(), FrameClass::Encrypted);
    let r = d.observe(meta(4), &patched(BEACON_RSN_PMF, 1, 0x40), &p).unwrap();
    assert_eq!(r.class(), FrameClass::Encrypted);
    let s = *d.stats();
    assert_eq!(s.frames, 7);
    assert_eq!(s.malformed, 2);
    assert_eq!(s.non_management, 1);
    assert_eq!(s.other_subtypes, 2);
    assert_eq!(s.encrypted_other, 2);
    assert_eq!(s.beacon_like, 0);

    d.clear();
    assert_eq!(*d.stats(), Default::default());
    assert_eq!(d.now_ms(), None);
    assert_eq!(d.bss_len(), 0);
}

#[test]
fn observe_frame_matches_observe() {
    let p = Policy::new();
    let mut a = DefaultDetector::new(DetectorConfig::new()).unwrap();
    let mut b = DefaultDetector::new(DetectorConfig::new()).unwrap();
    let mut with_fcs = [0u8; 74];
    with_fcs[..70].copy_from_slice(&BEACON_RSN_PMF);
    let frame = embedded_sec_wifi_mgmt_anomaly::MgmtFrame::parse_with_fcs(&with_fcs).unwrap();
    let ra = a.observe(meta_ch(0, 1), &BEACON_RSN_PMF, &p).unwrap();
    let rb = b.observe_frame(meta_ch(0, 1), &frame, &p).unwrap();
    assert_eq!(ra, rb);
    assert_eq!(a.stats(), b.stats());
}

#[test]
fn debug_output_redacts_tables() {
    let p = Policy::new();
    let mut d = DefaultDetector::new(DetectorConfig::new()).unwrap();
    d.observe(meta(0), &with_bssid(BEACON_RSN_PMF, [0x02, 0, 0, 0xab, 0xcd, 0xef]), &p)
        .unwrap();
    let s = std::format!("{d:?}");
    assert!(s.contains("bss_len: 1"));
    assert!(!s.contains("ab:cd:ef"));
    let state = std::format!("{:?}", d.bss().next().unwrap());
    assert!(state.contains("02:00:00:**:**:**"));
    assert!(!state.contains("ab:cd:ef"));
}
