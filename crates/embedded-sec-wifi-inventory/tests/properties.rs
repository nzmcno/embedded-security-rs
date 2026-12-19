//! Property tests: arbitrary observation sequences never panic and the table
//! invariants hold.

use embedded_sec_wifi_inventory::{
    ApObservation, Bssid, BssidMask, EvictionPolicy, ExportPolicy, Inventory, Ssid, SsidExport,
};
use proptest::prelude::*;

#[derive(Debug, Clone)]
enum Op {
    Observe {
        // Small key space so updates and evictions actually happen.
        last: u8,
        first: u8,
        ssid: Vec<u8>,
        channel: u8,
        rssi: i8,
        t: u64,
    },
    Expire {
        now: u64,
        max_age: u64,
    },
    Remove {
        last: u8,
    },
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (0u8..12, any::<u8>(), proptest::collection::vec(any::<u8>(), 0..40), any::<u8>(), any::<i8>(), any::<u64>())
            .prop_map(|(last, first, ssid, channel, rssi, t)| Op::Observe { last, first, ssid, channel, rssi, t }),
        1 => (any::<u64>(), any::<u64>()).prop_map(|(now, max_age)| Op::Expire { now, max_age }),
        1 => (0u8..12).prop_map(|last| Op::Remove { last }),
    ]
}

fn run<const N: usize>(policy: EvictionPolicy, ops: &[Op]) -> Result<(), TestCaseError> {
    let mut inv: Inventory<N> = Inventory::new(policy);
    for op in ops {
        match op {
            Op::Observe { last, first, ssid, channel, rssi, t } => {
                let Ok(ssid) = Ssid::new(ssid) else {
                    prop_assert!(ssid.len() > 32);
                    continue;
                };
                let bssid = Bssid::new([*first, 0, 0, 0, 0, *last]);
                let _ = inv.observe(&ApObservation::new(bssid, ssid, *channel, *rssi, *t));
            }
            Op::Expire { now, max_age } => {
                let before = inv.len();
                let removed = inv.expire(*now, *max_age);
                prop_assert_eq!(before - removed, inv.len());
            }
            Op::Remove { last } => {
                let _ = inv.remove(&Bssid::new([0x02, 0, 0, 0, 0, *last]));
            }
        }
        prop_assert!(inv.len() <= N);
        prop_assert_eq!(inv.iter().count(), inv.len());
        let mut prev: Option<Bssid> = None;
        for e in inv.iter() {
            if let Some(p) = prev {
                prop_assert!(p < e.bssid());
            }
            prev = Some(e.bssid());
            prop_assert!(e.first_seen_ms() <= e.last_seen_ms());
            prop_assert!(e.seen_count() >= 1);
            prop_assert!(inv.get(&e.bssid()).is_some());
        }
    }
    Ok(())
}

proptest! {
    #[test]
    fn reject_policy_never_panics(ops in proptest::collection::vec(op_strategy(), 0..200)) {
        run::<4>(EvictionPolicy::RejectNew, &ops)?;
    }

    #[test]
    fn evict_policy_never_panics(ops in proptest::collection::vec(op_strategy(), 0..200)) {
        run::<4>(EvictionPolicy::EvictLeastRecentlySeen, &ops)?;
        run::<1>(EvictionPolicy::EvictLeastRecentlySeen, &ops)?;
        run::<0>(EvictionPolicy::EvictLeastRecentlySeen, &ops)?;
    }

    #[test]
    fn masks_never_panic(octets in any::<[u8; 6]>(), bits in any::<u8>()) {
        let b = Bssid::new(octets);
        let masked = BssidMask::ZeroLowerBits(bits).apply(&b);
        prop_assert!(masked.is_some());
        let policy = ExportPolicy::new(BssidMask::ZeroLowerBits(bits), SsidExport::Omit);
        prop_assert_eq!(policy.is_ok(), bits <= 48);
        if let Some(m) = BssidMask::OuiOnly.apply(&b) {
            let o = m.octets();
            prop_assert_eq!(&o[..3], &octets[..3]);
            prop_assert_eq!(&o[3..], &[0u8, 0, 0][..]);
        }
    }

    #[test]
    fn ssid_new_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        match Ssid::new(&bytes) {
            Ok(s) => {
                prop_assert!(bytes.len() <= 32);
                prop_assert_eq!(s.as_bytes(), &bytes[..]);
            }
            Err(_) => prop_assert!(bytes.len() > 32),
        }
    }
}
