//! Decoding through the public API. Exact passcode values are checked by the
//! unit tests, because the public API cannot read them.

#[path = "../src/test_support.rs"]
mod test_support;

use embedded_sec_matter_onboarding_audit::{
    parse_manual_code, parse_qr, parse_qr_payloads, CommissioningFlow, DiscoveryCapabilities,
    Error, MAX_MANUAL_TEXT_LEN, MAX_QR_TEXT_LEN,
};
use test_support::{base38_encode, manual_code, with_check_digit, Fields};

/// Structure from Matter Core 1.0 §5.1.5.3: serial number "1234567890".
const TLV: [u8; 15] = [
    0x15, 0x2C, 0x00, 0x0A, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30, 0x18,
];

#[test]
fn qr_fields_are_exposed() {
    let payload = parse_qr(&Fields::CLEAN.qr_text(&[])).unwrap();
    assert_eq!(payload.version(), 0);
    assert_eq!(payload.vendor_id(), 0x1234);
    assert_eq!(payload.product_id(), 0x5678);
    assert_eq!(payload.commissioning_flow(), CommissioningFlow::Standard);
    assert_eq!(payload.discovery(), DiscoveryCapabilities::ON_NETWORK);
    assert_eq!(payload.discriminator(), 0x5A5);
    assert_eq!(payload.padding(), 0);
    assert_eq!(payload.tlv_len(), 0);
    assert!(!payload.tlv_is_framed());
}

#[test]
fn qr_flows() {
    for (flow, expected) in [
        (0, CommissioningFlow::Standard),
        (1, CommissioningFlow::UserIntent),
        (2, CommissioningFlow::Custom),
        (3, CommissioningFlow::Reserved(3)),
    ] {
        let text = Fields { flow, ..Fields::CLEAN }.qr_text(&[]);
        assert_eq!(parse_qr(&text).unwrap().commissioning_flow(), expected);
    }
}

#[test]
fn qr_tlv_length_and_framing() {
    let cases: [(&[u8], bool); 6] = [
        (&TLV, true),
        (&[0x15, 0x18], true),
        // Missing end, missing start, and one byte that cannot be both.
        (&TLV[..14], false),
        (&TLV[1..], false),
        (&[0x15], false),
        (&[0x18], false),
    ];
    for (tlv, framed) in cases {
        let payload = parse_qr(&Fields::CLEAN.qr_text(tlv)).unwrap();
        assert_eq!(payload.tlv_len(), tlv.len());
        assert_eq!(payload.tlv_is_framed(), framed);
        assert_eq!(payload.discriminator(), 0x5A5);
    }
}

#[test]
fn qr_needs_eleven_bytes() {
    let bytes = Fields::CLEAN.pack();
    for decoded in 1..11 {
        let text = format!("MT:{}", base38_encode(&bytes[..decoded]));
        assert_eq!(
            parse_qr(&text).err(),
            Some(Error::QrPayloadTooShort { decoded })
        );
    }
}

#[test]
fn qr_text_errors() {
    for (text, expected) in [
        ("", Error::Empty),
        ("M", Error::MissingPrefix),
        ("mt:M5L90MP500K64J00000", Error::MissingPrefix),
        (" MT:M5L90MP500K64J00000", Error::MissingPrefix),
        ("M5L90MP500K64J00000", Error::MissingPrefix),
        ("MT:", Error::EmptyPayload),
        (
            "MT:M5L90MP500K64J00000*M5L90MP500K64J00000",
            Error::Concatenated,
        ),
        // Lower case and trailing whitespace are outside the alphabet.
        (
            "MT:M5L90mP500K64J00000",
            Error::InvalidBase38Char { position: 8 },
        ),
        (
            "MT:M5L90MP500K64J00000\n",
            Error::InvalidBase38Char { position: 22 },
        ),
        // 18 characters: the last group has 3.
        (
            "MT:M5L90MP500K64J0000",
            Error::InvalidBase38Length { position: 18 },
        ),
        // "....." exceeds 24 bits.
        (
            "MT:M5L90.....K64J00000",
            Error::Base38ChunkOverflow { position: 8 },
        ),
    ] {
        assert_eq!(parse_qr(text).err(), Some(expected), "{text:?}");
    }
}

#[test]
fn qr_length_limit() {
    // Zeros are valid Base-38. 4290 of them are 858 full groups; 4 more encode
    // two bytes, which gives 4294 characters or 4297 bytes with the prefix.
    let longest = format!("MT:{}", "0".repeat(4290));
    assert!(longest.len() <= MAX_QR_TEXT_LEN);
    assert_eq!(parse_qr(&longest).unwrap().tlv_len(), 858 * 3 - 11);

    let too_long = format!("MT:{}", "0".repeat(4294));
    assert_eq!(too_long.len(), MAX_QR_TEXT_LEN + 1);
    assert_eq!(parse_qr(&too_long).err(), Some(Error::TooLong));
    assert_eq!(parse_qr_payloads(&too_long).err(), Some(Error::TooLong));

    // Exactly at the limit the length is accepted, and decoding goes on to
    // find the incomplete last group.
    let at_limit = format!("MT:{}", "0".repeat(4293));
    assert_eq!(at_limit.len(), MAX_QR_TEXT_LEN);
    assert_eq!(
        parse_qr(&at_limit).err(),
        Some(Error::InvalidBase38Length { position: 4293 })
    );
}

#[test]
fn concatenated_payloads_are_decoded_independently() {
    let good = Fields::CLEAN.content(&[]);
    // Payloads: valid, empty, invalid character, valid, empty (trailing "*").
    let text = format!("MT:{good}**0a*{good}*");
    let results = parse_qr_payloads(&text)
        .unwrap()
        .map(|payload| payload.map(|payload| payload.discriminator()))
        .collect::<Vec<_>>();
    // Offsets: 3 for the prefix, 19 for the first payload, two separators.
    assert_eq!(good.len(), 19);
    assert_eq!(
        results,
        [
            Ok(0x5A5),
            Err(Error::EmptyPayload),
            Err(Error::InvalidBase38Char { position: 25 }),
            Ok(0x5A5),
            Err(Error::EmptyPayload),
        ]
    );
}

#[test]
fn payload_iterator_stays_finished() {
    let text = Fields::CLEAN.qr_text(&[]);
    let mut payloads = parse_qr_payloads(&text).unwrap();
    assert!(payloads.next().is_some_and(|payload| payload.is_ok()));
    assert!(payloads.next().is_none());
    assert!(payloads.next().is_none());
}

#[test]
fn manual_short_code_has_no_identifiers() {
    let code = parse_manual_code(&Fields::CLEAN.short_code()).unwrap();
    assert_eq!(code.short_discriminator(), 0x5);
    assert_eq!(code.vendor_id(), None);
    assert_eq!(code.product_id(), None);
}

#[test]
fn manual_long_code_has_identifiers() {
    let code = parse_manual_code(&Fields::CLEAN.long_code()).unwrap();
    assert_eq!(code.short_discriminator(), 0x5);
    assert_eq!(code.vendor_id(), Some(0x1234));
    assert_eq!(code.product_id(), Some(0x5678));
}

#[test]
fn manual_separators_are_ignored() {
    for text in ["34970112332", "3497-011-2332", "3497 011 2332", "-34970112332 "] {
        assert_eq!(parse_manual_code(text).unwrap().short_discriminator(), 15);
    }
}

#[test]
fn manual_text_errors() {
    for (text, expected) in [
        ("", Error::Empty),
        ("---", Error::InvalidManualLength { digits: 0 }),
        ("3497011233", Error::InvalidManualLength { digits: 10 }),
        ("349701123320", Error::InvalidManualLength { digits: 12 }),
        ("34970112333", Error::CheckDigitMismatch),
        ("3497011233x", Error::InvalidManualChar { position: 10 }),
        ("3497.0112332", Error::InvalidManualChar { position: 4 }),
        // An Arabic-Indic digit is a decimal digit in Unicode, but not here.
        ("\u{0663}4970112332", Error::InvalidManualChar { position: 0 }),
    ] {
        assert_eq!(parse_manual_code(text).err(), Some(expected), "{text:?}");
    }
}

#[test]
fn manual_length_boundaries() {
    for digits in 0..=30usize {
        // The leading "-" keeps the text non-empty.
        let text = format!("-{}", "0".repeat(digits));
        let error = parse_manual_code(&text).err();
        let is_length_error = error == Some(Error::InvalidManualLength { digits });
        assert_eq!(is_length_error, digits != 11 && digits != 21, "{digits}");
    }

    let padded = format!("34970112332{}", "-".repeat(MAX_MANUAL_TEXT_LEN - 11));
    assert!(parse_manual_code(&padded).is_ok());
    let too_long = format!("{padded}-");
    assert_eq!(parse_manual_code(&too_long).err(), Some(Error::TooLong));
}

#[test]
fn manual_field_errors_after_a_valid_check_digit() {
    for (body, expected) in [
        // First digit 8 or 9: next version.
        ("8497011233", Error::UnsupportedManualVersion),
        ("94970112331234512345", Error::UnsupportedManualVersion),
        // Flag set in a short code, clear in a long code.
        ("7497011233", Error::VidPidFlagMismatch),
        ("34970112331234512345", Error::VidPidFlagMismatch),
        // Digits 2-6 above 65535 and digits 7-10 above 8191.
        ("3655361233", Error::ManualChunkOutOfRange),
        ("3497018192", Error::ManualChunkOutOfRange),
        // Vendor ID, then Product ID, above 65535.
        ("74970112336553600001", Error::ManualVendorProductOutOfRange),
        ("74970112330000165536", Error::ManualVendorProductOutOfRange),
    ] {
        let text = with_check_digit(body);
        assert_eq!(parse_manual_code(&text).err(), Some(expected), "{body}");
    }
}

#[test]
fn passcode_checks_agree_between_both_code_forms() {
    // (passcode, disallowed, out of range, SDK default)
    for (passcode, disallowed, out_of_range, sdk_default) in [
        (0, true, true, false),
        (1, false, false, false),
        (11_111_111, true, false, false),
        (12_345_678, true, false, false),
        (20_202_021, false, false, true),
        (99_999_998, false, false, false),
        (99_999_999, true, true, false),
        (100_000_000, false, true, false),
        (0x7FF_FFFF, false, true, false),
    ] {
        let fields = Fields { passcode, ..Fields::CLEAN };
        let qr = parse_qr(&fields.qr_text(&[])).unwrap();
        assert_eq!(qr.passcode_is_disallowed(), disallowed);
        assert_eq!(qr.passcode_is_out_of_range(), out_of_range);
        assert_eq!(qr.passcode_is_sdk_test_default(), sdk_default);

        let manual = parse_manual_code(&manual_code(0x5A5, passcode, None)).unwrap();
        assert_eq!(manual.passcode_is_disallowed(), disallowed);
        assert_eq!(manual.passcode_is_out_of_range(), out_of_range);
        assert_eq!(manual.passcode_is_sdk_test_default(), sdk_default);
    }
}
