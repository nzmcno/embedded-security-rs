//! Fuzz target: arbitrary bytes must never panic the reader or the inventory.
#![no_main]

use embedded_sec_mdns_inventory::{Inventory, MdnsPolicy, Message, RData};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(msg) = Message::parse(data) else {
        return;
    };
    let h = msg.header();
    assert_eq!(msg.questions().count(), usize::from(h.qdcount));
    for rec in msg.records() {
        if let RData::Txt(txt) = rec.data {
            let _ = txt.is_well_formed();
            for entry in txt.entries() {
                let _ = entry.key_is_valid();
            }
        }
    }
    let watch: &[&[u8]] = &[&b"serial"[..], &b"mac"[..]];
    let policy = MdnsPolicy::new().with_txt_key_watchlist(watch);
    let mut inv: Inventory<4> = Inventory::new();
    let now = u64::from(data.len() as u32);
    inv.observe(&msg, now, &policy, |_| {});
    assert!(inv.len() <= 4);
    inv.expire(u64::MAX);
    assert!(inv.is_empty());
});
