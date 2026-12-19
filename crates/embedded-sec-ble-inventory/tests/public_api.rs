//! Integration tests through the public API. Addresses are synthetic.

use embedded_sec_ble_inventory::{
    AddressKind, AddressType, BdAddr, DeviceKey, EvictionPolicy, Inventory, InventoryError,
    Observation, ObserveOutcome,
};

fn public(last: u8) -> BdAddr {
    // Locally administered style synthetic value 02:00:00:00:00:xx.
    BdAddr::from_be_bytes([0x02, 0, 0, 0, 0, last])
}

fn nrpa(last: u8) -> BdAddr {
    BdAddr::from_be_bytes([0x00, 0x11, 0x22, 0x33, 0x44, last])
}

#[test]
fn hci_order_round_trip_and_kind() {
    // HCI delivers least significant octet first.
    let wire = [0x01, 0x00, 0x00, 0x00, 0x00, 0xC0];
    let a = BdAddr::from_le_bytes(wire);
    assert_eq!(a.to_le_bytes(), wire);
    assert_eq!(std::format!("{a}"), "C0:00:00:00:00:01");
    let t = AddressType::from_hci(0x01).unwrap();
    assert_eq!(a.kind(t), AddressKind::RandomStatic);
    assert!(a.is_well_formed(t));
}

#[test]
fn fill_to_capacity_boundaries() {
    let mut inv = Inventory::<3>::new(EvictionPolicy::RejectNew);
    for i in 0..3u8 {
        assert_eq!(
            inv.observe(&Observation::new(public(i), AddressType::Public, u64::from(i))),
            Ok(ObserveOutcome::Inserted)
        );
    }
    assert_eq!(inv.len(), inv.capacity());
    assert_eq!(
        inv.observe(&Observation::new(public(9), AddressType::Public, 9)),
        Err(InventoryError::Full)
    );
    assert_eq!(inv.stats().observations, 4);
    assert_eq!(inv.stats().inserted, 3);
}

#[test]
fn rpa_churn_with_private_first_keeps_public() {
    let mut inv = Inventory::<4>::new(EvictionPolicy::EvictPrivateFirst);
    inv.observe(&Observation::new(public(1), AddressType::Public, 0)).unwrap();
    // 20 rotating non-resolvable private addresses.
    for i in 0..20u8 {
        inv.observe(&Observation::new(nrpa(i), AddressType::Random, 10 + u64::from(i)))
            .unwrap();
    }
    assert!(inv
        .get(&DeviceKey::new(public(1), AddressType::Public))
        .is_some());
    let counts = inv.kind_counts();
    assert_eq!(counts.public, 1);
    assert_eq!(counts.non_resolvable_private, 3);
    assert_eq!(inv.len(), 4);
}

#[test]
fn counters_saturate_without_panic() {
    let mut inv = Inventory::<1>::new(EvictionPolicy::RejectNew);
    let o = Observation::new(public(1), AddressType::Public, u64::MAX).with_rssi(i8::MIN);
    inv.observe(&o).unwrap();
    inv.observe(&o.with_rssi(i8::MAX)).unwrap();
    let e = inv.iter().next().unwrap();
    assert_eq!(e.last_seen_ms(), u64::MAX);
    let r = e.rssi().unwrap();
    // i8::MAX (127) is the HCI "not available" marker and is ignored.
    assert_eq!((r.min, r.max, r.samples), (i8::MIN, i8::MIN, 1));
    assert_eq!(inv.expire(0, 0), 0);
    assert_eq!(inv.expire(u64::MAX, 0), 0);
}

#[test]
fn empty_name_and_shortened_then_complete() {
    let mut inv = Inventory::<1>::new(EvictionPolicy::RejectNew);
    let k = DeviceKey::new(public(1), AddressType::Public);
    inv.observe(&Observation::new(public(1), AddressType::Public, 1).with_name(b"", false))
        .unwrap();
    assert_eq!(inv.get(&k).unwrap().name().unwrap().as_str(), Some(""));
    inv.observe(&Observation::new(public(1), AddressType::Public, 2).with_name(b"Sensor", true))
        .unwrap();
    let n = inv.get(&k).unwrap().name().unwrap();
    assert!(n.is_complete());
    assert_eq!(n.as_str(), Some("Sensor"));
}
