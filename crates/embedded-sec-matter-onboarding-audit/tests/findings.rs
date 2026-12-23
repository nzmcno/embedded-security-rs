//! Every finding code, triggered and not triggered.

#[path = "../src/test_support.rs"]
mod test_support;

use embedded_sec_matter_onboarding_audit::{
    audit_manual, audit_manual_text, audit_qr, audit_qr_text, parse_manual_code, parse_qr,
    DiscoveryCapabilities, Error, FindingKind, Findings, Policy, Severity,
};
use test_support::{manual_code, Fields};

const NONE: [(Severity, &str); 0] = [];

/// Severities and codes in order of detection.
fn summary(findings: &Findings<16>) -> Vec<(Severity, &'static str)> {
    assert_eq!(findings.dropped(), 0);
    findings
        .iter()
        .map(|finding| (finding.severity, finding.kind.code()))
        .collect()
}

fn production(fields: Fields) -> Vec<(Severity, &'static str)> {
    summary(&audit_qr_text(&fields.qr_text(&[]), &Policy::production()))
}

fn development(fields: Fields) -> Vec<(Severity, &'static str)> {
    summary(&audit_qr_text(&fields.qr_text(&[]), &Policy::development()))
}

#[test]
fn clean_labels_have_no_findings() {
    assert_eq!(production(Fields::CLEAN), NONE);
    // SDK default test payload (TestHelpers.h:44): VID 12, PID 1, Soft-AP.
    let findings: Findings<16> =
        audit_qr_text("MT:M5L90MP500K64J00000", &Policy::production());
    assert!(findings.is_empty());
    assert_eq!(findings.highest_severity(), None);

    for text in [Fields::CLEAN.short_code(), Fields::CLEAN.long_code()] {
        let findings: Findings<16> = audit_manual_text(&text, &Policy::production());
        assert!(findings.is_empty());
    }
}

#[test]
fn sdk_example_label_depends_on_the_policy() {
    // first_example.md:104: VID 0xFFF1, SDK passcode and discriminator.
    let text = "MT:-24J0AFN00KA0648G00";
    assert_eq!(
        summary(&audit_qr_text(text, &Policy::production())),
        [
            (Severity::High, "MOB-PASSCODE-TEST"),
            (Severity::Low, "MOB-DISCRIMINATOR-TEST"),
            (Severity::High, "MOB-VID-TEST"),
        ]
    );
    assert_eq!(
        summary(&audit_qr_text(text, &Policy::development())),
        [
            (Severity::Info, "MOB-PASSCODE-TEST"),
            (Severity::Info, "MOB-DISCRIMINATOR-TEST"),
        ]
    );
}

#[test]
fn passcode_findings() {
    for (passcode, expected) in [
        (0, Some("MOB-PASSCODE-DISALLOWED")),
        (1, None),
        (87_654_321, Some("MOB-PASSCODE-DISALLOWED")),
        (99_999_998, None),
        (99_999_999, Some("MOB-PASSCODE-DISALLOWED")),
        (100_000_000, Some("MOB-PASSCODE-RANGE")),
        (0x7FF_FFFF, Some("MOB-PASSCODE-RANGE")),
    ] {
        let expected = expected
            .map(|code| (Severity::High, code))
            .into_iter()
            .collect::<Vec<_>>();
        let fields = Fields { passcode, ..Fields::CLEAN };
        // These are defects in development too.
        assert_eq!(production(fields), expected);
        assert_eq!(development(fields), expected);
        let manual = manual_code(0, passcode, None);
        assert_eq!(
            summary(&audit_manual_text(&manual, &Policy::production())),
            expected
        );
    }
}

#[test]
fn test_discriminator_neighbours_are_fine() {
    for discriminator in [0xEFF, 0xF01] {
        assert_eq!(production(Fields { discriminator, ..Fields::CLEAN }), NONE);
    }
}

#[test]
fn vendor_id_ranges() {
    for (vendor_id, expected) in [
        (0x0000, Some((Severity::Medium, "MOB-VID-UNSPECIFIED"))),
        (0x0001, None),
        (0xFFF0, None),
        (0xFFF1, Some((Severity::High, "MOB-VID-TEST"))),
        (0xFFF2, Some((Severity::High, "MOB-VID-TEST"))),
        (0xFFF3, Some((Severity::High, "MOB-VID-TEST"))),
        (0xFFF4, Some((Severity::High, "MOB-VID-TEST"))),
        (0xFFF5, Some((Severity::High, "MOB-VID-RESERVED"))),
        (0xFFFF, Some((Severity::High, "MOB-VID-RESERVED"))),
    ] {
        let expected = expected.into_iter().collect::<Vec<_>>();
        let fields = Fields { vendor_id, ..Fields::CLEAN };
        assert_eq!(production(fields), expected);
        assert_eq!(
            summary(&audit_manual_text(&fields.long_code(), &Policy::production())),
            expected
        );
        // Without IDs in the code there is nothing to report.
        assert_eq!(
            summary(&audit_manual_text(&fields.short_code(), &Policy::production())),
            NONE
        );
    }
}

#[test]
fn test_vendor_ids_are_expected_in_development() {
    for vendor_id in 0xFFF1..=0xFFF4 {
        assert_eq!(development(Fields { vendor_id, ..Fields::CLEAN }), NONE);
    }
}

#[test]
fn product_id_zero_needs_a_vendor() {
    let named = Fields { product_id: 0, ..Fields::CLEAN };
    assert_eq!(production(named), [(Severity::High, "MOB-PID-ZERO")]);
    let unnamed = Fields { vendor_id: 0, ..named };
    assert_eq!(
        production(unnamed),
        [(Severity::Medium, "MOB-VID-UNSPECIFIED")]
    );
}

#[test]
fn reserved_flow() {
    for flow in 0..=2 {
        assert_eq!(production(Fields { flow, ..Fields::CLEAN }), NONE);
    }
    assert_eq!(
        production(Fields { flow: 3, ..Fields::CLEAN }),
        [(Severity::High, "MOB-FLOW-RESERVED")]
    );
}

#[test]
fn discovery_bits_depend_on_the_known_mask() {
    let strict = Policy::production().with_known_discovery(DiscoveryCapabilities::MATTER_1_0);
    for bit in 0..8 {
        let discovery = 1u8 << bit;
        let text = Fields { discovery, ..Fields::CLEAN }.qr_text(&[]);
        let reserved = [(Severity::Medium, "MOB-DISCOVERY-RESERVED")];
        let by_default = summary(&audit_qr_text(&text, &Policy::production()));
        let by_matter_1_0 = summary(&audit_qr_text(&text, &strict));
        assert_eq!(by_default == reserved, bit >= 6, "bit {bit}");
        assert_eq!(by_matter_1_0 == reserved, bit >= 3, "bit {bit}");
    }
    assert_eq!(
        production(Fields { discovery: 0, ..Fields::CLEAN }),
        [(Severity::Low, "MOB-DISCOVERY-NONE")]
    );
}

#[test]
fn every_padding_bit_is_reported() {
    for bit in 0..4 {
        let padding = 1u8 << bit;
        assert_eq!(
            production(Fields { padding, ..Fields::CLEAN }),
            [(Severity::Medium, "MOB-QR-PADDING")]
        );
    }
}

#[test]
fn tlv_presence_and_framing() {
    let framed = Fields::CLEAN.qr_text(&[0x15, 0x18]);
    assert_eq!(
        summary(&audit_qr_text(&framed, &Policy::production())),
        [(Severity::Info, "MOB-TLV-PRESENT")]
    );
    let unframed = Fields::CLEAN.qr_text(&[0x15, 0x00]);
    assert_eq!(
        summary(&audit_qr_text(&unframed, &Policy::production())),
        [
            (Severity::Info, "MOB-TLV-PRESENT"),
            (Severity::Low, "MOB-TLV-FRAMING"),
        ]
    );
}

#[test]
fn unsupported_version_hides_all_other_findings() {
    for version in 1..=7 {
        let fields = Fields {
            version,
            passcode: 0,
            flow: 3,
            padding: 0xF,
            ..Fields::CLEAN
        };
        assert_eq!(production(fields), [(Severity::High, "MOB-QR-VERSION")]);
    }
}

#[test]
fn undecodable_texts_become_findings() {
    let policy = Policy::production();
    for (text, code) in [
        ("", "MOB-E-EMPTY"),
        ("https://example.com", "MOB-E-PREFIX"),
        ("MT:", "MOB-E-EMPTY-PAYLOAD"),
        ("MT:M5L90MP500K64J0000$", "MOB-E-BASE38-CHAR"),
        ("MT:M5L90MP500K64J0000", "MOB-E-BASE38-LENGTH"),
        ("MT:.....MP500K64J00000", "MOB-E-BASE38-OVERFLOW"),
        ("MT:M5L90", "MOB-E-QR-SHORT"),
    ] {
        assert_eq!(
            summary(&audit_qr_text(text, &policy)),
            [(Severity::High, code)],
            "{text:?}"
        );
    }
    for (text, code) in [
        ("34970112331", "MOB-E-CHECK-DIGIT"),
        ("3497011233", "MOB-E-MANUAL-LENGTH"),
        ("3497011233O", "MOB-E-MANUAL-CHAR"),
    ] {
        assert_eq!(
            summary(&audit_manual_text(text, &policy)),
            [(Severity::High, code)],
            "{text:?}"
        );
    }
}

#[test]
fn concatenated_findings_name_their_payload() {
    let good = Fields::CLEAN.content(&[]);
    let bad = Fields { flow: 3, ..Fields::CLEAN }.content(&[]);
    let text = format!("MT:{good}*{bad}*?");
    let findings: Findings<16> = audit_qr_text(&text, &Policy::production());
    let located = findings
        .iter()
        .map(|finding| (finding.payload_index, finding.kind))
        .collect::<Vec<_>>();
    // Offset of "?": 3 + 19 + 1 + 19 + 1.
    assert_eq!(
        located,
        [
            (0, FindingKind::QrConcatenated),
            (1, FindingKind::FlowReserved),
            (
                2,
                FindingKind::Undecodable(Error::InvalidBase38Char { position: 43 })
            ),
        ]
    );
}

#[test]
fn worst_payload_yields_nine_findings() {
    let worst = Fields {
        version: 0,
        vendor_id: 0xFFF1,
        product_id: 0,
        flow: 3,
        discovery: 0xFF,
        discriminator: 0xF00,
        passcode: 0,
        padding: 0xF,
    };
    let findings: Findings<9> = audit_qr_text(&worst.qr_text(&[0]), &Policy::production());
    assert_eq!(findings.len(), 9);
    assert_eq!(findings.dropped(), 0);
}

#[test]
fn text_and_payload_entry_points_agree() {
    let fields = Fields { vendor_id: 0xFFF1, passcode: 20_202_021, ..Fields::CLEAN };
    let policy = Policy::production();

    let text = fields.qr_text(&[]);
    let from_payload: Findings<16> = audit_qr(&parse_qr(&text).unwrap(), &policy);
    assert_eq!(from_payload, audit_qr_text(&text, &policy));

    let text = fields.long_code();
    let from_code: Findings<16> = audit_manual(&parse_manual_code(&text).unwrap(), &policy);
    assert_eq!(from_code, audit_manual_text(&text, &policy));
    assert_eq!(from_code.len(), 2);
}

#[test]
fn display_contains_severity_code_and_payload() {
    let findings: Findings<16> = audit_qr_text("MT:", &Policy::production());
    let line = findings.iter().next().unwrap().to_string();
    assert_eq!(line, "[high] MOB-E-EMPTY-PAYLOAD (payload 0): no Base-38 content");
}
