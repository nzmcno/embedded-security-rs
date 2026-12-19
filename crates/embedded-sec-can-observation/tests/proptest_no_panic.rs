//! Property tests: arbitrary metadata sequences never panic and tables stay bounded.

use embedded_sec_can_observation::{
    dlc_to_len, frame_bits, BusErrorKind, BusTiming, CanId, CanObserver, CanPolicy,
    ControllerStatus, FdFlags, FrameMeta, IdRule, StuffingAssumption, MAX_FINDINGS,
};
use proptest::prelude::*;

fn arb_id() -> impl Strategy<Value = CanId> {
    prop_oneof![
        (0u16..=0x7FF).prop_map(|r| CanId::standard(r).unwrap()),
        (0u32..=0x1FFF_FFFF).prop_map(|r| CanId::extended(r).unwrap()),
    ]
}

fn arb_frame() -> impl Strategy<Value = FrameMeta> {
    (arb_id(), 0u8..=15, any::<bool>(), any::<bool>(), any::<u32>(), any::<u8>()).prop_map(
        |(id, dlc, fd, remote, t, fill)| {
            let len = usize::from(dlc_to_len(dlc, fd).unwrap());
            let payload = [fill; 64];
            if fd {
                FrameMeta::fd(id, dlc, &payload[..len], FdFlags { brs: remote, esi: false }, u64::from(t))
                    .unwrap()
            } else if remote {
                FrameMeta::classic_remote(id, dlc, u64::from(t)).unwrap()
            } else {
                FrameMeta::classic(id, dlc, &payload[..len], u64::from(t)).unwrap()
            }
        },
    )
}

proptest! {
    #[test]
    fn constructors_never_panic(raw in any::<u32>(), dlc in any::<u8>(), len in 0usize..80, fd in any::<bool>()) {
        let id = CanId::extended(raw).unwrap_or(CanId::standard(0).unwrap());
        let payload = [0u8; 80];
        let r = if fd {
            FrameMeta::fd(id, dlc, &payload[..len], FdFlags::default(), 0)
        } else {
            FrameMeta::classic(id, dlc, &payload[..len], 0)
        };
        // Valid exactly when the DLC exists and the length matches.
        let ok = dlc_to_len(dlc, fd).map(usize::from) == Some(len);
        prop_assert_eq!(r.is_ok(), ok);
    }

    #[test]
    fn worst_case_never_below_unstuffed(frame in arb_frame()) {
        let lo = frame_bits(&frame, StuffingAssumption::None);
        let hi = frame_bits(&frame, StuffingAssumption::WorstCase);
        prop_assert!(hi.total() >= lo.total());
        prop_assert_eq!(hi.data, lo.data);
    }

    #[test]
    fn observer_bounded(
        frames in proptest::collection::vec(arb_frame(), 0..128),
        errors in proptest::collection::vec((0u8..7, any::<u32>()), 0..32),
        counters in proptest::collection::vec((any::<u16>(), any::<u16>()), 0..16),
    ) {
        let rules = [
            IdRule::new(CanId::standard(0x100).unwrap()).with_period(10_000, 1_000).with_dlc(8),
        ];
        let mut policy = CanPolicy::new(&rules);
        policy.timing = Some(BusTiming::new(500_000, 2_000_000).unwrap());
        let mut o: CanObserver<'_, 4> = CanObserver::new(policy);
        for f in &frames {
            let out = o.observe_frame(f);
            prop_assert!(out.len() <= MAX_FINDINGS);
            prop_assert!(o.tracked_ids() <= 4);
        }
        for (k, t) in errors {
            let kind = match k {
                0 => BusErrorKind::Bit,
                1 => BusErrorKind::Stuff,
                2 => BusErrorKind::Crc,
                3 => BusErrorKind::Form,
                4 => BusErrorKind::Acknowledge,
                5 => BusErrorKind::Overrun,
                _ => BusErrorKind::Other,
            };
            let _ = o.observe_error_frame(kind, u64::from(t));
        }
        for (tec, rec) in counters {
            let _ = o.observe_status(ControllerStatus::from_counters(tec, rec));
        }
        let _ = o.bus_load_permille(u64::MAX);
    }
}
