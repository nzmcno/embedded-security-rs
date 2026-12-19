#![no_main]

use embedded_sec_usb_descriptor_audit::{
    audit_configuration, audit_device, descriptors, AuditConfig, Findings, Speed,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // First byte selects the speed so speed-dependent rules are exercised.
    let (selector, bytes) = match data.split_first() {
        Some((s, rest)) => (*s, rest),
        None => (0, data),
    };
    let speed = match selector % 6 {
        0 => None,
        1 => Some(Speed::Low),
        2 => Some(Speed::Full),
        3 => Some(Speed::High),
        4 => Some(Speed::Super),
        _ => Some(Speed::SuperPlus),
    };
    let mut config = AuditConfig::new();
    config.speed = speed;
    config.max_string_index = Some(selector);

    // Iterator invariant: offsets strictly increase by at least two bytes.
    let mut last: Option<usize> = None;
    for raw in descriptors(bytes).flatten() {
        if let Some(prev) = last {
            assert!(raw.offset() >= prev + 2);
        }
        last = Some(raw.offset());
        let _ = raw.view();
    }

    let mut findings: Findings<32> = Findings::new();
    let _ = audit_device(bytes, &config, &mut findings);
    findings.clear();
    let _ = audit_configuration(bytes, &config, &mut findings);
    assert!(findings.len() <= 32);
});
