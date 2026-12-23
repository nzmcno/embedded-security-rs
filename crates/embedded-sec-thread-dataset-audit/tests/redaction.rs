//! No `Debug` or `Display` output may contain the network key, the PSKc, or
//! four neighbouring bytes of them.

#[path = "../src/test_support.rs"]
mod test_support;

use embedded_sec_thread_dataset_audit::{
    audit_dataset, audit_dataset_bytes, audit_dataset_hex, parse_dataset, parse_dataset_hex,
    Element, Error, FindingKind, Findings, Policy, SecretStatus, MAX_FINDINGS,
};
use std::collections::BTreeSet;
use std::fmt::{Debug, Display};
use test_support::{extended_tlv, hex, tlv, Fields};

fn debug_of(output: &mut Vec<String>, value: &impl Debug) {
    output.push(format!("{value:?}"));
    output.push(format!("{value:#?}"));
    // Requests hexadecimal for all integers inside.
    output.push(format!("{value:02x?}"));
    output.push(format!("{value:02X?}"));
}

fn both_of<T: Debug + Display>(output: &mut Vec<String>, value: &T) {
    debug_of(output, value);
    output.push(value.to_string());
}

fn findings_of(output: &mut Vec<String>, findings: &Findings<MAX_FINDINGS>) {
    debug_of(output, findings);
    for finding in findings.iter() {
        both_of(output, finding);
        both_of(output, &finding.kind);
        both_of(output, &finding.severity);
    }
}

/// Everything printable that the crate derives from these bytes, supplied both
/// ways.
fn output_of(bytes: &[u8]) -> Vec<String> {
    let mut output = Vec::new();
    let text = hex(bytes);
    for result in [parse_dataset(bytes), parse_dataset_hex(&text)] {
        debug_of(&mut output, &result);
        match result {
            Ok(dataset) => {
                for policy in [Policy::active(), Policy::pending()] {
                    findings_of(&mut output, &audit_dataset(&dataset, &policy));
                }
                if let Some(name) = dataset.network_name() {
                    both_of(&mut output, &name);
                }
                for unknown in dataset.unknown_tlvs() {
                    debug_of(&mut output, unknown);
                }
            }
            Err(error) => both_of(&mut output, &error),
        }
    }
    for policy in [Policy::active(), Policy::pending()] {
        findings_of(&mut output, &audit_dataset_bytes(bytes, &policy));
        findings_of(&mut output, &audit_dataset_hex(&text, &policy));
    }
    output
}

fn without_whitespace(text: &str) -> String {
    text.split_whitespace().collect()
}

/// Every run of four bytes of a secret as hexadecimal digits, as lists of
/// numbers, as text, and as the hexadecimal text printed as a byte list.
fn forbidden(secret: &[u8; 16]) -> Vec<String> {
    let mut patterns = Vec::new();
    for window in secret.windows(4) {
        let digits = hex(window);
        patterns.push(digits.to_uppercase());
        patterns.push(String::from_utf8_lossy(window).into_owned());
        for list in [
            format!("{window:?}"),
            format!("{window:02x?}"),
            format!("{window:02X?}"),
            format!("{:?}", digits.as_bytes()),
            format!("{:02x?}", digits.as_bytes()),
        ] {
            patterns.push(without_whitespace(list.trim_matches(['[', ']'])));
        }
        patterns.push(digits);
    }
    patterns
}

/// Audits all inputs and searches the output. Most inputs print much the same,
/// so each distinct text is searched only once.
fn assert_nothing_leaks(inputs: &[Vec<u8>], forbidden: &[String]) {
    let mut texts = BTreeSet::new();
    for bytes in inputs {
        texts.extend(output_of(bytes).iter().map(|text| without_whitespace(text)));
    }
    for text in &texts {
        for pattern in forbidden {
            assert!(!text.contains(pattern.as_str()), "{pattern:?} in {text:?}");
        }
    }
}

fn synthetic_secrets() -> Vec<String> {
    let mut patterns = forbidden(&test_support::NETWORK_KEY);
    patterns.extend(forbidden(&test_support::PSKC));
    patterns
}

#[test]
fn the_search_finds_leaks() {
    // Guards the test itself: each way of printing the key is recognised.
    let secrets = synthetic_secrets();
    let key = test_support::NETWORK_KEY;
    for leak in [
        format!("{key:?}"),
        format!("{key:#?}"),
        format!("{key:02x?}"),
        hex(&key),
        hex(&key).to_uppercase(),
        String::from_utf8_lossy(&key).into_owned(),
        format!("{:?}", hex(&key).as_bytes()),
    ] {
        let leak = without_whitespace(&leak);
        assert!(
            secrets.iter().any(|pattern| leak.contains(pattern.as_str())),
            "{leak}"
        );
    }
}

#[test]
fn intact_datasets() {
    let inputs = [Fields::CLEAN.encode(), Fields::PENDING.encode()];
    assert_nothing_leaks(&inputs, &synthetic_secrets());
}

#[test]
fn truncated_datasets() {
    let bytes = Fields::PENDING.encode();
    let inputs: Vec<_> = (0..bytes.len()).map(|end| bytes[..end].to_vec()).collect();
    assert_nothing_leaks(&inputs, &synthetic_secrets());
}

#[test]
fn datasets_with_one_damaged_byte() {
    let bytes = Fields::CLEAN.encode();
    let mut inputs = Vec::new();
    for (index, byte) in bytes.iter().enumerate() {
        for replacement in [0x00, 0x03, 0x04, 0x05, 0x10, 0x4A, 0xFF, byte ^ 0x01] {
            let mut damaged = bytes.clone();
            damaged[index] = replacement;
            inputs.push(damaged);
        }
    }
    assert_nothing_leaks(&inputs, &synthetic_secrets());
}

#[test]
fn secrets_with_wrong_lengths_and_extended_form() {
    let mut inputs = Vec::new();
    for (tlv_type, secret) in [(5, test_support::NETWORK_KEY), (4, test_support::PSKC)] {
        let long = [secret, secret].concat();
        for len in 0..=long.len() {
            inputs.push(tlv(tlv_type, &long[..len]));
            inputs.push(extended_tlv(tlv_type, &long[..len]));
            // The same bytes in a TLV of unknown type.
            inputs.push(tlv(200, &long[..len]));
        }
    }
    assert_nothing_leaks(&inputs, &synthetic_secrets());
}

/// The documented limit of the redaction: with a wrong type byte, the key is
/// read as another element and shown like it.
#[test]
fn a_key_labelled_as_a_name_is_shown() {
    let dataset = parse_dataset(&tlv(3, &test_support::NETWORK_KEY)).unwrap();
    let name = dataset.network_name().unwrap();
    assert_eq!(name.as_bytes(), &test_support::NETWORK_KEY);
    assert_eq!(dataset.network_key(), SecretStatus::Missing);
}

#[test]
fn published_example_is_not_printed_even_when_reported() {
    // OpenThread v2026.12.0, src/cli/README_DATASET.md:581.
    let key = 0x0011_2233_4455_6677_8899_AABB_CCDD_EEFF_u128.to_be_bytes();
    // esp-idf v5.5.1, components/openthread/Kconfig:95.
    let pskc = 0x1048_10E2_3151_00AF_D6BC_9215_A6BF_AC53_u128.to_be_bytes();
    let bytes = Fields {
        network_key: Some(key),
        pskc: Some(pskc),
        ..Fields::CLEAN
    }
    .encode();
    let findings: Findings<MAX_FINDINGS> = audit_dataset_bytes(&bytes, &Policy::active());
    assert!(findings.contains(FindingKind::NetworkKeyExample));
    assert!(findings.contains(FindingKind::PskcExample));

    let mut secrets = forbidden(&key);
    secrets.extend(forbidden(&pskc));
    assert_nothing_leaks(&[bytes], &secrets);
}

#[test]
fn different_secrets_give_the_same_output() {
    let output = output_of(&Fields::PENDING.encode());
    for byte in [0x01, 0x05, 0x7F, 0xFE] {
        let other = Fields {
            network_key: Some([byte; 16]),
            pskc: Some([byte ^ 0x40; 16]),
            ..Fields::PENDING
        };
        assert_eq!(output_of(&other.encode()), output);
    }
}

#[test]
fn messages_contain_no_long_number_and_codes_are_unique() {
    let elements = [
        Element::ActiveTimestamp,
        Element::PendingTimestamp,
        Element::DelayTimer,
        Element::Channel,
        Element::ChannelMask,
        Element::PanId,
        Element::ExtendedPanId,
        Element::NetworkName,
        Element::MeshLocalPrefix,
        Element::NetworkKey,
        Element::Pskc,
        Element::SecurityPolicy,
    ];
    let errors = [
        Error::Empty,
        Error::TooLong,
        Error::Truncated { offset: 1 },
        Error::WrongLength {
            element: Element::NetworkKey,
            offset: 1,
        },
        Error::DuplicateTlv { offset: 1 },
        Error::MalformedChannelMask { offset: 1 },
        Error::InvalidHexDigit { position: 1 },
        Error::OddHexLength,
    ];
    let mut kinds = vec![
        FindingKind::NetworkKeyZero,
        FindingKind::NetworkKeyExample,
        FindingKind::PskcZero,
        FindingKind::PskcExample,
        FindingKind::PanIdBroadcast,
        FindingKind::PanIdDefault,
        FindingKind::ExtendedPanIdInvalid,
        FindingKind::ExtendedPanIdDefault,
        FindingKind::NetworkNameInvalid,
        FindingKind::NetworkNameDefault,
        FindingKind::MeshLocalPrefixInvalid,
        FindingKind::MeshLocalPrefixDefault,
        FindingKind::ChannelOutOfRange,
        FindingKind::ChannelPageNotEvaluated,
        FindingKind::ChannelNotInMask,
        FindingKind::ChannelMaskEmpty,
        FindingKind::WakeUpChannelPresent,
        FindingKind::ActiveTimestampInvalid,
        FindingKind::PendingTimestampInvalid,
        FindingKind::DelayTimerShort,
        FindingKind::DelayTimerLong,
        FindingKind::PendingElementsInActive,
        FindingKind::ObtainNetworkKeyEnabled,
        FindingKind::NativeCommissioningEnabled,
        FindingKind::ExternalCommissioningEnabled,
        FindingKind::LegacyRoutersEnabled,
        FindingKind::CommercialCommissioningEnabled,
        FindingKind::AutonomousEnrollmentEnabled,
        FindingKind::NetworkKeyProvisioningEnabled,
        FindingKind::NonCcmRoutersEnabled,
        FindingKind::VersionThresholdUnused,
        FindingKind::PolicyReservedBits,
        FindingKind::PolicyExtraFlags,
        FindingKind::KeyRotationTooShort,
        FindingKind::KeyRotationTooLong,
        FindingKind::ExtendedLengthUsed { offset: 1 },
        FindingKind::UnknownTlv { offset: 1 },
    ];
    kinds.extend(elements.map(FindingKind::Missing));
    kinds.extend(errors.map(FindingKind::Undecodable));

    let mut codes = Vec::new();
    for kind in kinds {
        let mut output = Vec::new();
        both_of(&mut output, &kind);
        for text in output {
            let longest_number = text
                .split(|character: char| !character.is_ascii_digit())
                .map(str::len)
                .max();
            assert!(longest_number < Some(4), "{text}");
        }
        assert!(kind.code().starts_with("TDA-"));
        codes.push(kind.code());
    }

    let count = codes.len();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), count, "codes must be unique");
}

#[test]
fn a_dataset_holds_only_the_status() {
    let dataset = parse_dataset(&Fields::CLEAN.encode()).unwrap();
    assert_eq!(dataset.network_key(), SecretStatus::Set);
    let text = format!("{dataset:?}");
    assert!(text.contains("network_key: Set"));
    assert!(text.contains("pskc: Set"));
}
