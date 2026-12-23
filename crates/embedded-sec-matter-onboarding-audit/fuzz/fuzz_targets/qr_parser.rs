#![no_main]

//! Feeds the input to the QR parser twice: as text, and as payload bytes that
//! the test encoder turns into valid Base-38. The second path always gets past
//! the text checks, so its result can be verified.

#[path = "../../src/test_support.rs"]
mod test_support;

use embedded_sec_matter_onboarding_audit::{
    audit_qr_text, parse_qr, Error, Findings, Policy, MAX_QR_TEXT_LEN,
};
use libfuzzer_sys::fuzz_target;

fn audit(text: &str) {
    for policy in [Policy::production(), Policy::development()] {
        let findings: Findings<8> = audit_qr_text(text, &policy);
        assert!(findings.len() <= 8);
        assert_eq!(findings.is_empty(), findings.highest_severity().is_none());
        for finding in findings.iter() {
            assert!(finding.kind.code().starts_with("MOB-"));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        audit(text);
        audit(&format!("MT:{text}"));
    }

    let text = format!("MT:{}", test_support::base38_encode(data));
    audit(&text);
    match parse_qr(&text) {
        Ok(payload) => {
            assert_eq!(data[0] & 0b111, 0);
            assert_eq!(payload.padding(), data[10] >> 4);
            assert_eq!(payload.tlv_len(), data.len() - 11);
        }
        Err(Error::EmptyPayload) => assert!(data.is_empty()),
        Err(Error::QrPayloadTooShort { decoded }) => {
            assert_eq!(decoded, data.len());
            assert!(decoded < 11);
        }
        Err(Error::UnsupportedQrVersion) => {
            assert!(data.len() >= 11);
            assert_ne!(data[0] & 0b111, 0);
        }
        Err(Error::TooLong) => assert!(text.len() > MAX_QR_TEXT_LEN),
        Err(error) => panic!("valid Base-38 was rejected: {error}"),
    }
});
