//! No `Debug` or `Display` output may contain the passcode, a part of it, or
//! the text it was decoded from.

#[path = "../src/test_support.rs"]
mod test_support;

use embedded_sec_matter_onboarding_audit::{
    audit_manual_text, audit_qr_text, parse_manual_code, parse_qr, parse_qr_payloads, Error,
    FindingKind, Findings, Policy,
};
use std::fmt::{Debug, Display};
use test_support::Fields;

fn debug_of(output: &mut Vec<String>, value: &impl Debug) {
    output.push(format!("{value:?}"));
    output.push(format!("{value:#?}"));
}

fn both_of<T: Debug + Display>(output: &mut Vec<String>, value: &T) {
    debug_of(output, value);
    output.push(value.to_string());
}

fn findings_of(output: &mut Vec<String>, findings: &Findings<16>) {
    debug_of(output, findings);
    for finding in findings.iter() {
        both_of(output, finding);
        both_of(output, &finding.kind);
        both_of(output, &finding.severity);
    }
}

/// Everything printable that the crate derives from this device's codes.
fn all_output(fields: &Fields) -> Vec<String> {
    let mut output = Vec::new();
    let qr = fields.qr_text(&[]);
    let twice = format!("{qr}*{}", fields.content(&[]));
    let manual_codes = [fields.short_code(), fields.long_code()];

    debug_of(&mut output, &parse_qr(&qr));
    for text in [&qr, &twice] {
        let mut payloads = parse_qr_payloads(text).unwrap();
        debug_of(&mut output, &payloads);
        while let Some(payload) = payloads.next() {
            debug_of(&mut output, &payload);
            debug_of(&mut output, &payloads);
        }
    }
    for text in &manual_codes {
        debug_of(&mut output, &parse_manual_code(text));
    }

    for policy in [Policy::production(), Policy::development()] {
        for text in [&qr, &twice] {
            findings_of(&mut output, &audit_qr_text(text, &policy));
        }
        for text in &manual_codes {
            findings_of(&mut output, &audit_manual_text(text, &policy));
        }

        // The same codes with each character damaged in turn, and cut short.
        for index in 0..qr.len() {
            for replacement in ["a", ".", "0"] {
                let mut damaged = qr.clone();
                damaged.replace_range(index..=index, replacement);
                findings_of(&mut output, &audit_qr_text(&damaged, &policy));
            }
            findings_of(&mut output, &audit_qr_text(&qr[..index], &policy));
        }
        for text in &manual_codes {
            for index in 0..text.len() {
                for replacement in ["x", "9", "0"] {
                    let mut damaged = text.clone();
                    damaged.replace_range(index..=index, replacement);
                    findings_of(&mut output, &audit_manual_text(&damaged, &policy));
                }
                findings_of(&mut output, &audit_manual_text(&text[..index], &policy));
            }
        }
    }
    output
}

/// Bytes as a derived `Debug` prints them inside a slice or array.
fn byte_list(bytes: &[u8]) -> String {
    format!("{bytes:?}").trim_matches(['[', ']']).to_owned()
}

/// The passcode in common notations, its two halves as they appear in manual
/// codes, the encoded texts, and the bytes of all of these.
fn forbidden(fields: &Fields) -> Vec<String> {
    let passcode = fields.passcode;
    let content = fields.content(&[]);
    let short = fields.short_code();
    let long = fields.long_code();
    let digits = short.bytes().map(|byte| byte - b'0').collect::<Vec<_>>();
    vec![
        format!("{passcode}"),
        format!("{passcode:08}"),
        format!("{passcode:x}"),
        format!("{passcode:X}"),
        format!("{passcode:o}"),
        format!("{passcode:b}"),
        byte_list(&passcode.to_le_bytes()),
        byte_list(&passcode.to_be_bytes()),
        // The input or decoded bytes, as a derived `Debug` on a type that
        // borrows the text or buffers the payload would print them. Bytes 7 to
        // 10 of the packed structure hold the passcode.
        byte_list(content[10..15].as_bytes()),
        byte_list(content[15..].as_bytes()),
        byte_list(&fields.pack()[7..]),
        byte_list(short[1..6].as_bytes()),
        byte_list(&digits[1..6]),
        // Manual code: high 13 bits, low 14 bits, and digits 2-6.
        format!("{:04}", passcode >> 14),
        format!("{:05}", passcode & 0x3FFF),
        short[1..6].to_owned(),
        // Base-38: the groups that hold passcode bits, and the whole content.
        content[10..15].to_owned(),
        content[15..].to_owned(),
        content,
        short[..10].to_owned(),
        long[..10].to_owned(),
        short,
        long,
    ]
}

fn assert_nothing_leaks(fields: &Fields) {
    let forbidden = forbidden(fields);
    for text in all_output(fields) {
        for secret in &forbidden {
            assert!(!text.contains(secret.as_str()), "{secret:?} in {text:?}");
        }
    }
}

#[test]
fn ordinary_passcode_is_never_printed() {
    assert_nothing_leaks(&Fields::CLEAN);
}

#[test]
fn sdk_test_passcode_is_never_printed_even_when_reported() {
    let fields = Fields { passcode: 20_202_021, ..Fields::CLEAN };
    let findings: Findings<16> = audit_qr_text(&fields.qr_text(&[]), &Policy::production());
    assert!(findings.contains(FindingKind::PasscodeTestDefault));
    assert_nothing_leaks(&fields);
}

#[test]
fn disallowed_passcode_is_never_printed_even_when_reported() {
    let fields = Fields { passcode: 87_654_321, ..Fields::CLEAN };
    let findings: Findings<16> = audit_qr_text(&fields.qr_text(&[]), &Policy::production());
    assert!(findings.contains(FindingKind::PasscodeDisallowed));
    assert_nothing_leaks(&fields);
}

#[test]
fn out_of_range_passcode_is_never_printed_even_when_reported() {
    let fields = Fields { passcode: 123_456_780, ..Fields::CLEAN };
    let findings: Findings<16> = audit_qr_text(&fields.qr_text(&[]), &Policy::production());
    assert!(findings.contains(FindingKind::PasscodeOutOfRange));
    assert_nothing_leaks(&fields);
}

#[test]
fn payload_debug_marks_the_passcode_as_redacted() {
    let qr = parse_qr(&Fields::CLEAN.qr_text(&[])).unwrap();
    assert!(format!("{qr:?}").contains("passcode: <redacted>"));
    let manual = parse_manual_code(&Fields::CLEAN.long_code()).unwrap();
    assert!(format!("{manual:?}").contains("passcode: <redacted>"));
}

#[test]
fn no_message_contains_an_eight_digit_number() {
    // Messages must not state a passcode, not even a publicly known one.
    let errors = [
        Error::Empty,
        Error::TooLong,
        Error::MissingPrefix,
        Error::EmptyPayload,
        Error::Concatenated,
        Error::InvalidBase38Char { position: 1 },
        Error::InvalidBase38Length { position: 1 },
        Error::Base38ChunkOverflow { position: 1 },
        Error::QrPayloadTooShort { decoded: 1 },
        Error::UnsupportedQrVersion,
        Error::InvalidManualChar { position: 1 },
        Error::InvalidManualLength { digits: 1 },
        Error::CheckDigitMismatch,
        Error::UnsupportedManualVersion,
        Error::VidPidFlagMismatch,
        Error::ManualChunkOutOfRange,
        Error::ManualVendorProductOutOfRange,
    ];
    let mut kinds = vec![
        FindingKind::QrPaddingNonZero,
        FindingKind::QrConcatenated,
        FindingKind::PasscodeDisallowed,
        FindingKind::PasscodeOutOfRange,
        FindingKind::PasscodeTestDefault,
        FindingKind::DiscriminatorTestDefault,
        FindingKind::VendorIdTest,
        FindingKind::VendorIdUnspecified,
        FindingKind::VendorIdReserved,
        FindingKind::ProductIdZero,
        FindingKind::FlowReserved,
        FindingKind::DiscoveryReservedBits,
        FindingKind::DiscoveryNone,
        FindingKind::TlvPresent,
        FindingKind::TlvFraming,
    ];
    kinds.extend(errors.map(FindingKind::Undecodable));

    let mut codes = Vec::new();
    for kind in kinds {
        let mut output = Vec::new();
        both_of(&mut output, &kind);
        for text in output {
            let longest_number = text
                .split(|c: char| !c.is_ascii_digit())
                .map(str::len)
                .max();
            assert!(longest_number < Some(8), "{text}");
        }
        assert!(kind.code().starts_with("MOB-"));
        codes.push(kind.code());
    }

    let count = codes.len();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), count, "codes must be unique");
}
