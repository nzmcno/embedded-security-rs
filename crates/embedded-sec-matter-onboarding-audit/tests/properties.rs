//! Property tests: no panic on arbitrary text, and round trips through the
//! test encoder.

#[path = "../src/test_support.rs"]
mod test_support;

use embedded_sec_matter_onboarding_audit::{
    audit_manual_text, audit_qr_text, parse_manual_code, parse_qr, Error, Findings, Policy,
};
use proptest::collection::vec;
use proptest::prelude::*;
use test_support::{base38_encode, manual_code, Fields};

/// Fields of a version 0 payload.
fn any_fields() -> impl Strategy<Value = Fields> {
    (
        any::<u16>(),
        any::<u16>(),
        0u8..4,
        any::<u8>(),
        0u16..0x1000,
        0u32..0x800_0000,
        0u8..16,
    )
        .prop_map(
            |(
                vendor_id,
                product_id,
                flow,
                discovery,
                discriminator,
                passcode,
                padding,
            )| Fields {
                version: 0,
                vendor_id,
                product_id,
                flow,
                discovery,
                discriminator,
                passcode,
                padding,
            },
        )
}

/// Text over the characters that matter to both parsers.
fn near_valid_text() -> impl Strategy<Value = String> {
    const CHARACTERS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-.* a";
    vec(0..CHARACTERS.len(), 0..80).prop_map(|indices| {
        indices
            .into_iter()
            .map(|index| char::from(CHARACTERS[index]))
            .collect()
    })
}

fn audit_everything(text: &str) {
    for policy in [Policy::production(), Policy::development()] {
        let small: Findings<1> = audit_qr_text(text, &policy);
        let large: Findings<64> = audit_qr_text(text, &policy);
        assert_eq!(small.len() + small.dropped(), large.len() + large.dropped());
        assert_eq!(small.highest_severity(), large.highest_severity());
        let manual: Findings<16> = audit_manual_text(text, &policy);
        assert_eq!(manual.dropped(), 0);
    }
}

proptest! {
    #[test]
    fn arbitrary_text_never_panics(bytes in vec(any::<u8>(), 0..200)) {
        let text = String::from_utf8_lossy(&bytes);
        audit_everything(&text);
        audit_everything(&format!("MT:{text}"));
    }

    #[test]
    fn near_valid_text_never_panics(text in near_valid_text()) {
        audit_everything(&text);
        audit_everything(&format!("MT:{text}"));
    }

    #[test]
    fn digit_strings_never_panic(digits in vec(0u8..10, 0..30)) {
        let text = digits.iter().map(|digit| char::from(b'0' + digit)).collect::<String>();
        audit_everything(&text);
    }

    #[test]
    fn qr_round_trip(fields in any_fields(), tlv in vec(any::<u8>(), 0..40)) {
        let payload = parse_qr(&fields.qr_text(&tlv)).unwrap();
        prop_assert_eq!(payload.vendor_id(), fields.vendor_id);
        prop_assert_eq!(payload.product_id(), fields.product_id);
        prop_assert_eq!(payload.discovery().bits(), fields.discovery);
        prop_assert_eq!(payload.discriminator(), fields.discriminator);
        prop_assert_eq!(payload.padding(), fields.padding);
        prop_assert_eq!(payload.tlv_len(), tlv.len());
        let in_range = (1..=99_999_998).contains(&fields.passcode);
        prop_assert_eq!(payload.passcode_is_out_of_range(), !in_range);
    }

    #[test]
    fn other_versions_are_rejected(
        base in any_fields(),
        version in 1u8..8,
        tlv in vec(any::<u8>(), 0..40),
    ) {
        let text = Fields { version, ..base }.qr_text(&tlv);
        prop_assert_eq!(parse_qr(&text).unwrap_err(), Error::UnsupportedQrVersion);
    }

    #[test]
    fn manual_round_trip(
        discriminator in 0u16..0x1000,
        passcode in 0u32..0x800_0000,
        ids in proptest::option::of((any::<u16>(), any::<u16>())),
    ) {
        let code = parse_manual_code(&manual_code(discriminator, passcode, ids)).unwrap();
        prop_assert_eq!(u16::from(code.short_discriminator()), discriminator >> 8);
        prop_assert_eq!(code.vendor_id().zip(code.product_id()), ids);
        let in_range = (1..=99_999_998).contains(&passcode);
        prop_assert_eq!(code.passcode_is_out_of_range(), !in_range);
    }

    #[test]
    fn any_eleven_or_more_bytes_of_version_0_decode(bytes in vec(any::<u8>(), 11..200)) {
        let mut bytes = bytes;
        bytes[0] &= !0b111;
        let payload = parse_qr(&format!("MT:{}", base38_encode(&bytes))).unwrap();
        prop_assert_eq!(payload.padding(), bytes[10] >> 4);
        prop_assert_eq!(payload.tlv_len(), bytes.len() - 11);
    }

    #[test]
    fn one_wrong_digit_is_always_detected(
        fields in any_fields(),
        index in 0usize..21,
        change in 1u8..10,
    ) {
        let mut digits = fields.long_code().into_bytes();
        digits[index] = b'0' + (digits[index] - b'0' + change) % 10;
        let text = String::from_utf8(digits).unwrap();
        prop_assert!(parse_manual_code(&text).is_err());
    }
}
