//! Property tests: arbitrary observation sequences keep invariants.

use embedded_sec_ble_inventory::{AddressType, BdAddr, EvictionPolicy, Inventory, Observation};
use proptest::prelude::*;

fn policy(i: u8) -> EvictionPolicy {
    match i % 3 {
        0 => EvictionPolicy::RejectNew,
        1 => EvictionPolicy::EvictLeastRecentlySeen,
        _ => EvictionPolicy::EvictPrivateFirst,
    }
}

proptest! {
    #[test]
    fn invariants_hold(
        p in any::<u8>(),
        ops in proptest::collection::vec(
            (any::<[u8; 6]>(), any::<bool>(), any::<u64>(), any::<i8>(),
             proptest::collection::vec(any::<u8>(), 0..64), any::<bool>(), any::<u8>()),
            0..200,
        ),
    ) {
        let mut inv = Inventory::<8>::new(policy(p));
        for (addr, random, t, rssi, name, complete, action) in ops {
            let ty = if random { AddressType::Random } else { AddressType::Public };
            let a = BdAddr::from_be_bytes(addr);
            let _ = a.is_well_formed(ty);
            let obs = Observation::new(a, ty, t).with_rssi(rssi).with_name(&name, complete);
            let _ = inv.observe(&obs);
            if action % 17 == 0 {
                let _ = inv.expire(t, u64::from(action));
            }
            prop_assert!(inv.len() <= inv.capacity());
            prop_assert_eq!(inv.len(), inv.iter().count());
            for e in inv.iter() {
                prop_assert!(e.first_seen_ms() <= e.last_seen_ms());
                prop_assert!(e.count() >= 1);
                if let Some(n) = e.name() {
                    prop_assert!(n.as_bytes().len() <= embedded_sec_ble_inventory::MAX_NAME_LEN);
                }
                if let Some(r) = e.rssi() {
                    prop_assert!(r.min <= r.last && r.last <= r.max);
                }
            }
        }
    }
}
