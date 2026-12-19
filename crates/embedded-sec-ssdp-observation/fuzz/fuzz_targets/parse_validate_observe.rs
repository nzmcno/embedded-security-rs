//! Fuzz target: arbitrary datagrams must never panic the parser, the field
//! helpers, the validator or the inventory.
#![no_main]

use embedded_sec_ssdp_observation::fields::{parse_location, parse_max_age, parse_usn};
use embedded_sec_ssdp_observation::{
    validate, DeviceInventory, KnownHeader, ParseLimits, SsdpMessage, SsdpPolicy,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_location(data);
    let _ = parse_max_age(data);
    let _ = parse_usn(data);
    let Ok(msg) = SsdpMessage::<'_, 16>::parse(data, &ParseLimits::new()) else {
        return;
    };
    assert!(msg.headers().len() <= 16);
    let _ = msg.get(KnownHeader::Location);
    let report = validate(&msg, &SsdpPolicy::new(), |_| {});
    let _ = report.highest;
    let mut inv: DeviceInventory<2> = DeviceInventory::new();
    let _ = inv.observe(&msg, u64::from(data.len() as u32));
    assert!(inv.len() <= 2);
    inv.expire(u64::MAX);
    assert!(inv.is_empty());
});
