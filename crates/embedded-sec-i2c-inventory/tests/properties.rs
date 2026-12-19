//! Property and public-API tests for the record layer (no `embedded-hal`
//! feature required).

use embedded_sec_i2c_inventory::{
    Address10, Address7, BusId, DeviceAddress, Error, Inventory, RecordOutcome,
};
use proptest::prelude::*;

fn arb_address() -> impl Strategy<Value = DeviceAddress> {
    prop_oneof![
        any::<u8>().prop_filter_map("7-bit range", |r| Address7::new(r).ok().map(DeviceAddress::Seven)),
        (0u16..0x400).prop_filter_map("10-bit range", |r| Address10::new(r).ok().map(DeviceAddress::Ten)),
    ]
}

proptest! {
    #[test]
    fn address7_validation_never_panics(raw in any::<u8>()) {
        match Address7::new(raw) {
            Ok(a) => {
                prop_assert!(raw <= 0x7F);
                prop_assert_eq!(a.is_reserved(), raw < 0x08 || raw > 0x77);
                prop_assert_eq!(Address7::new_device(raw).is_ok(), !a.is_reserved());
            }
            Err(e) => {
                prop_assert!(raw > 0x7F);
                prop_assert_eq!(e, Error::InvalidAddress(u16::from(raw)));
            }
        }
    }

    #[test]
    fn record_sequences_keep_order_and_times(
        ops in proptest::collection::vec((0u8..3, arb_address(), any::<bool>(), 0u64..100), 0..128)
    ) {
        let mut inv: Inventory<16> = Inventory::new();
        for (bus, addr, responded, now) in ops {
            match inv.record_presence(BusId(bus), addr, responded, now) {
                Ok(_) | Err(Error::CapacityExhausted) => {}
                Err(Error::ReservedAddress(_)) => {
                    let reserved = matches!(addr, DeviceAddress::Seven(a) if a.is_reserved());
                    prop_assert!(reserved);
                }
                Err(other) => prop_assert!(false, "unexpected error {:?}", other),
            }
        }
        prop_assert!(inv.len() <= 16);
        let mut prev: Option<(BusId, DeviceAddress)> = None;
        for r in inv.iter() {
            prop_assert!(r.first_seen() <= r.last_seen());
            prop_assert!(r.responses() <= r.observations());
            let k = (r.bus(), r.address());
            if let Some(p) = prev {
                prop_assert!(p < k);
            }
            prev = Some(k);
        }
    }
}

#[test]
fn ten_bit_records_coexist_with_seven_bit() {
    let mut inv: Inventory<4> = Inventory::new();
    let seven = DeviceAddress::Seven(Address7::new_device(0x50).unwrap());
    let ten = DeviceAddress::Ten(Address10::new(0x050).unwrap());
    assert_eq!(inv.record_presence(BusId(0), ten, true, 1), Ok(RecordOutcome::Inserted));
    assert_eq!(inv.record_presence(BusId(0), seven, true, 1), Ok(RecordOutcome::Inserted));
    let order: Vec<DeviceAddress> = inv.iter().map(|r| r.address()).collect();
    assert_eq!(order, vec![seven, ten]);
}
