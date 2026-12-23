//! Property tests: no panics on arbitrary input, structural invariants.

use embedded_sec_ble_tracker_detect::{
    classify, classify_with, Confidence, CorrelationKey, FollowDetector, FollowPolicy,
    LocationBucket, SeparationState, SessionSalt, Sighting, TrackerFormat, BUILTIN_RULES,
    MAX_TRACKED_BUCKETS,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn classify_never_panics(data in proptest::collection::vec(any::<u8>(), 0..400)) {
        let a = classify(&data);
        let b = classify_with(&data, &[BUILTIN_RULES, BUILTIN_RULES]);
        prop_assert_eq!(a, b);
        if let Some(c) = a {
            if matches!(c.format(), TrackerFormat::UnknownRegistered(_)) {
                prop_assert_eq!(c.state(), SeparationState::NotIndicated);
                prop_assert_eq!(c.confidence(), Confidence::Low);
                prop_assert!(!c.has_stable_fragment());
            }
            let salt = SessionSalt::new([0x5A; 16]);
            let k1 = CorrelationKey::derive(&salt, &c, &[0; 6]);
            let k2 = CorrelationKey::derive(&salt, &c, &[0; 6]);
            prop_assert_eq!(k1, k2);
            let _ = format!("{c:?}");
        }
    }

    #[test]
    fn fmdn_state_follows_frame_type_for_any_eid(
        utp in any::<bool>(),
        eid in proptest::collection::vec(any::<u8>(), 20..=20),
        flags in proptest::option::of(any::<u8>()),
    ) {
        let len = 1 + 2 + 1 + 20 + u8::from(flags.is_some());
        let frame = if utp { 0x41 } else { 0x40 };
        let mut adv = vec![len, 0x16, 0xAA, 0xFE, frame];
        adv.extend_from_slice(&eid);
        if let Some(f) = flags {
            adv.push(f);
        }
        let c = classify(&adv).unwrap();
        prop_assert_eq!(c.format(), TrackerFormat::GoogleFmdn);
        let want = if utp { SeparationState::Separated } else { SeparationState::NotIndicated };
        prop_assert_eq!(c.state(), want);
        // EID is a fragment only outside UTP (in UTP the address is fixed).
        prop_assert_eq!(c.has_stable_fragment(), !utp);
    }

    #[test]
    fn dult_state_is_bit_zero(net in any::<u8>(), near in any::<u8>(), payload_len in 0usize..=22) {
        let len = u8::try_from(1 + 2 + 2 + payload_len).unwrap();
        let mut adv = vec![len, 0x16, 0xB2, 0xFC, net, near];
        adv.extend(std::iter::repeat(0xAA).take(payload_len));
        let c = classify(&adv).unwrap();
        prop_assert_eq!(c.format(), TrackerFormat::DultAccessory);
        let want = if near & 1 == 1 { SeparationState::NearOwner } else { SeparationState::Separated };
        prop_assert_eq!(c.state(), want);
        prop_assert_eq!(c.network_id(), Some(net));
        // §3.8: only a payload of at least 6 octets is a fragment.
        prop_assert_eq!(c.has_stable_fragment(), payload_len >= 6);
    }

    #[test]
    fn apple_type_12_short_bodies(
        second in prop_oneof![Just(0x02u8), Just(0x19u8), any::<u8>()],
        tail in proptest::collection::vec(any::<u8>(), 0..=24),
    ) {
        // Body `12 <second> <tail>` of 2..=26 octets (never the 27-octet full
        // frame): near-owner only for `12 02 xx xx`, otherwise no state.
        let len = u8::try_from(1 + 2 + 2 + tail.len()).unwrap();
        let mut adv = vec![len, 0xFF, 0x4C, 0x00, 0x12, second];
        adv.extend_from_slice(&tail);
        let c = classify(&adv).unwrap();
        if second == 0x02 && tail.len() == 2 {
            prop_assert_eq!(c.format(), TrackerFormat::AppleFindMy);
            prop_assert_eq!(c.state(), SeparationState::NearOwner);
        } else {
            prop_assert!(matches!(c.format(), TrackerFormat::UnknownRegistered(_)));
            prop_assert_eq!(c.state(), SeparationState::NotIndicated);
        }
        prop_assert_eq!(c.confidence(), Confidence::Low);
        prop_assert!(!c.has_stable_fragment());
    }

    #[test]
    fn detector_invariants(
        ops in proptest::collection::vec((0u64..4000, 0u32..12, 0u32..24, 0u8..3), 0..300),
        k in 1u8..=8,
        t in 0u64..10_000,
    ) {
        let policy = FollowPolicy::balanced().with_min_buckets(k).with_min_span_s(t);
        let mut det = FollowDetector::<6>::new(policy).unwrap();
        let mut now = 0u64;
        for (dt, bucket, key, st) in ops {
            now = now.saturating_add(dt);
            let state = match st {
                0 => SeparationState::Separated,
                1 => SeparationState::NearOwner,
                _ => SeparationState::NotIndicated,
            };
            let s = Sighting::new(now, LocationBucket(bucket), CorrelationKey::from_raw(key), TrackerFormat::Tile, state);
            let o = det.observe(&s).unwrap();
            prop_assert!(det.len() <= 6);
            if let Some(f) = o.following {
                prop_assert!(f.distinct_buckets >= k);
                prop_assert!(f.span_s >= t);
                prop_assert!(state != SeparationState::NearOwner);
            }
            for tr in det.tracked() {
                prop_assert!(usize::from(tr.distinct_buckets) <= MAX_TRACKED_BUCKETS);
                prop_assert!(tr.first_seen_s <= tr.last_seen_s);
                prop_assert!(now.saturating_sub(tr.last_seen_s) <= policy.idle_expiry_s);
            }
        }
    }

    #[test]
    fn time_regression_never_panics(times in proptest::collection::vec(any::<u64>(), 0..64)) {
        let mut det = FollowDetector::<3>::new(FollowPolicy::sensitive()).unwrap();
        for (i, t) in times.into_iter().enumerate() {
            let key = CorrelationKey::from_raw(u32::try_from(i % 5).unwrap());
            let _ = det.observe(&Sighting::new(t, LocationBucket(0), key, TrackerFormat::AppleFindMy, SeparationState::Separated));
            prop_assert!(det.len() <= 3);
        }
    }
}
