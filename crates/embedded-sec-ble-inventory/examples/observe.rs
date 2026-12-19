//! Feed synthetic observations into an inventory and print a summary.
//!
//! Run later (not executed in the authoring phase):
//! `cargo run --example observe`

use embedded_sec_ble_inventory::{AddressType, BdAddr, EvictionPolicy, Inventory, Observation};

fn main() {
    let mut inv = Inventory::<8>::new(EvictionPolicy::EvictPrivateFirst);
    let observations = [
        (BdAddr::from_be_bytes([0x02, 0, 0, 0, 0, 0x01]), AddressType::Public, 0u64, -55i8),
        (BdAddr::from_be_bytes([0xC0, 0, 0, 0, 0, 0x02]), AddressType::Random, 100, -70),
        (BdAddr::from_be_bytes([0x40, 0x12, 0x34, 0x56, 0x78, 0x9A]), AddressType::Random, 200, -80),
        (BdAddr::from_be_bytes([0x02, 0, 0, 0, 0, 0x01]), AddressType::Public, 300, -50),
    ];
    for (addr, ty, t, rssi) in observations {
        let obs = Observation::new(addr, ty, t).with_rssi(rssi);
        match inv.observe(&obs) {
            Ok(outcome) => println!("{outcome:?}"),
            Err(e) => println!("rejected: {e}"),
        }
    }
    for e in inv.iter() {
        // Display of the address is an explicit opt-in; Debug is redacted.
        println!(
            "{} {:?} seen {}..{} ms x{} rssi {:?}",
            e.key().address,
            e.kind(),
            e.first_seen_ms(),
            e.last_seen_ms(),
            e.count(),
            e.rssi()
        );
    }
    println!("{:?}", inv.kind_counts());
    println!("expired: {}", inv.expire(60_000, 30_000));
}
