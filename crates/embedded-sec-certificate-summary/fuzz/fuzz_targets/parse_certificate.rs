//! Fuzz target: `parse_certificate` must never panic and must respect its
//! documented bounds on every input.
#![no_main]

use embedded_sec_certificate_summary::{
    parse_certificate, MAX_DNS_NAMES, MAX_NAME_LEN, MAX_SERIAL_LEN,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(summary) = parse_certificate(data) {
        assert!(summary.serial.len() <= MAX_SERIAL_LEN);
        assert!(summary.issuer.raw.len() <= MAX_NAME_LEN);
        assert!(summary.subject.raw.len() <= MAX_NAME_LEN);
        if let Some(san) = &summary.subject_alt_names {
            assert!(san.dns_names().len() <= MAX_DNS_NAMES);
            assert!(usize::from(san.total) >= san.dns_names().len());
        }
        assert!(summary.fingerprint_sha256.is_some());
    }
});
