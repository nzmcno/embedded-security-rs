//! Fuzz the full validation + policy path. Asserts: no panic, bounded sink,
//! successful validation consumes the whole input.
#![no_main]

use embedded_sec_ndef_inspect::policy::{assess_message, Findings, NdefPolicy};
use embedded_sec_ndef_inspect::{validate_message, Limits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = Limits::new();
    if let Ok(summary) = validate_message(data, &limits) {
        assert_eq!(summary.total_len, data.len());
    }
    let mut findings: Findings<16> = Findings::new();
    let _ = assess_message(data, &limits, &NdefPolicy::new(), &mut findings);
    assert!(findings.len() <= 16);
});
