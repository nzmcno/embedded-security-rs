//! Property tests: no panics on arbitrary input, bounded state.

mod common;

use common::*;
use embedded_sec_wifi_mgmt_anomaly::{
    parse_mgmt_frame, BodyView, Detector, DetectorConfig, FloodKey, KnownNetwork, MacAddr,
    MgmtFrame, Policy, RxMeta, SecurityClass, ELEMENT_WALK_LIMIT, MAX_FINDINGS_PER_FRAME,
};
use proptest::prelude::*;

static LAB_APS: [MacAddr; 1] = [AP_MAC];
static NETS: [KnownNetwork<'static>; 1] = [KnownNetwork::new(b"lab-net", SecurityClass::Rsn)
    .with_bssids(&LAB_APS)
    .with_pmf_required(true)];

/// A fixture with one byte overwritten, or fully random bytes.
fn frame_strategy() -> impl Strategy<Value = std::vec::Vec<u8>> {
    let fixtures: [&'static [u8]; 8] = [
        &DEAUTH_UNICAST,
        &DEAUTH_BROADCAST,
        &DEAUTH_BROADCAST_MMIE,
        &DEAUTH_PROTECTED,
        &DISASSOC,
        &BEACON_RSN_PMF,
        &BEACON_OPEN,
        &ACTION,
    ];
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..200),
        (0usize..8, any::<usize>(), any::<u8>(), any::<usize>()).prop_map(
            move |(which, pos, value, cut)| {
                let base = fixtures[which];
                let mut v = base.to_vec();
                if !v.is_empty() {
                    let i = pos % v.len();
                    v[i] = value;
                    v.truncate(cut % (v.len() + 1));
                }
                v
            }
        ),
    ]
}

proptest! {
    #[test]
    fn parsing_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        if let Ok(f) = parse_mgmt_frame(&bytes) {
            prop_assert!(f.header().header_len() + f.body().len() == bytes.len());
            if let Ok(BodyView::Beacon(b)) = f.body_view() {
                prop_assert!(usize::from(b.elements.elements) <= ELEMENT_WALK_LIMIT);
            }
        }
        let _ = MgmtFrame::parse_with_fcs(&bytes);
    }

    #[test]
    fn mutated_fixtures_never_panic(frame in frame_strategy()) {
        if let Ok(f) = parse_mgmt_frame(&frame) {
            let _ = f.body_view();
        }
    }

    #[test]
    fn detector_state_stays_bounded(
        steps in proptest::collection::vec(
            (any::<u64>(), 0u64..3_000, any::<bool>(), any::<u8>(), any::<i8>(), frame_strategy()),
            1..60,
        ),
        transmitter_key in any::<bool>(),
        realert in 0u64..20_000,
    ) {
        let key = if transmitter_key { FloodKey::Transmitter } else { FloodKey::Bssid };
        let cfg = DetectorConfig::new()
            .with_flood(1_000, 3, 2)
            .with_flood_key(key)
            .with_realert_interval_ms(realert)
            .with_idle_timeout_ms(0); // expire() then removes everything
        let mut d: Detector<3, 2, 4, 3> = Detector::new(cfg).unwrap();
        let pmf = [AP_MAC];
        let policy = Policy::new().with_networks(&NETS).with_pmf_required_bssids(&pmf);
        let mut t: u64 = 1_000_000;
        for (jump, delta, backwards, channel, rssi, frame) in &steps {
            // Mostly forward time with occasional backwards and huge jumps.
            t = if *backwards { t.saturating_sub(*delta) } else { t.saturating_add(*delta) };
            if jump % 17 == 0 {
                t = *jump;
            }
            let meta = RxMeta::new(t, *channel, *rssi);
            if let Ok(report) = d.observe(meta, frame, &policy) {
                prop_assert!(report.len() <= MAX_FINDINGS_PER_FRAME);
                prop_assert_eq!(report.findings().count(), report.len());
            }
            prop_assert!(d.bss_len() <= 3);
            prop_assert!(d.flood_len() <= 2);
            prop_assert!(d.reason_stats().as_slice().len() <= 3);
            prop_assert!(d.reason_stats().as_slice().windows(2).all(|w| w[0].code < w[1].code));
        }
        prop_assert_eq!(d.stats().frames as usize, steps.len());
        let removed = d.expire(u64::MAX);
        prop_assert!(removed <= 5);
        prop_assert_eq!(d.bss_len() + d.flood_len(), 0);
    }
}
