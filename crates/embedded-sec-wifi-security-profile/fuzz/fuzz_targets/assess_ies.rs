#![no_main]

use embedded_sec_wifi_security_profile::{assess, SecurityPolicy};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // First two octets: Capability Information (LE); rest: IE region.
    let (cap, ies) = match data.split_first_chunk::<2>() {
        Some((cap, rest)) => (u16::from_le_bytes(*cap), rest),
        None => (0, data),
    };
    let a = assess::<8>(cap, ies, &SecurityPolicy::recommended());
    assert_eq!(
        usize::from(a.finding_count()),
        a.findings().len() + usize::from(a.dropped())
    );
    for f in a.findings() {
        assert!(Some(f.severity) <= a.highest_severity());
    }
});
