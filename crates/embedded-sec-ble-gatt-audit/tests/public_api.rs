//! Integration tests through the public API. UUIDs are synthetic except
//! well-known SIG 16-bit aliases used only as neutral examples.

use embedded_sec_ble_gatt_audit::{
    audit, Access, Characteristic, FindingKind, Findings, Policy, Properties,
    SecurityRequirement, Severity, Uuid,
};

const SVC: Uuid = Uuid::Uuid128(0x0000_BB00_0000_4000_8000_0000_0000_0002);
const CTRL: Uuid = Uuid::Uuid128(0x0000_BB01_0000_4000_8000_0000_0000_0002);
const UPDATE_SVC: Uuid = Uuid::Uuid16(0xFFF1);

fn secure() -> SecurityRequirement {
    SecurityRequirement::new()
        .with_encryption(true)
        .with_authentication(true)
        .with_min_key_size(16)
}

#[test]
fn sixteen_bit_policy_matches_128_bit_metadata() {
    // Policy lists the 16-bit alias, metadata carries the 128-bit base form.
    let list = [Uuid::Uuid16(0x2A19)];
    let policy = Policy::new().with_sensitive_characteristics(&list);
    let full = Uuid::Uuid128(0x0000_2A19_0000_1000_8000_0080_5F9B_34FB);
    let chars = [Characteristic::new(
        Uuid::Uuid16(0x180F),
        full,
        Properties::from_bits(Properties::READ),
    )];
    let mut out = Findings::<4>::new();
    let s = audit(&[], &chars, &policy, &mut out);
    assert_eq!(s.sensitive, 1);
    assert!(out.contains(&FindingKind::SensitiveUnencrypted {
        access: Access::Read
    }));
}

#[test]
fn full_review_scenario() {
    let sensitive = [CTRL];
    let review = [UPDATE_SVC];
    let policy = Policy::new()
        .with_sensitive_characteristics(&sensitive)
        .with_review_services(&review)
        .with_min_key_size(16);
    let chars = [
        // Compliant sensitive control point.
        Characteristic::new(
            SVC,
            CTRL,
            Properties::from_bits(Properties::WRITE | Properties::INDICATE),
        )
        .with_handle(0x0020)
        .with_read(secure())
        .with_write(secure()),
        // Same UUID in another instance with write-without-response and weak key.
        Characteristic::new(
            SVC,
            CTRL,
            Properties::from_bits(Properties::WRITE_WITHOUT_RESPONSE),
        )
        .with_handle(0x0030)
        .with_write(secure().with_min_key_size(8)),
        // Non-sensitive readable value: no findings by default.
        Characteristic::new(UPDATE_SVC, Uuid::Uuid16(0x2A26), Properties::from_bits(Properties::READ)),
    ];
    let mut out = Findings::<16>::new();
    let s = audit(&[SVC, UPDATE_SVC], &chars, &policy, &mut out);
    assert_eq!(s.services, 2);
    assert_eq!(s.characteristics, 3);
    assert_eq!(s.sensitive, 2);
    let f = out.as_slice();
    assert_eq!(f[0].kind, FindingKind::ReviewService);
    assert_eq!(f[0].service, UPDATE_SVC);
    assert!(out.contains(&FindingKind::SensitiveWriteWithoutResponse));
    assert!(out.contains(&FindingKind::KeySizeBelowPolicy {
        access: Access::Write,
        key_size: 8,
        required: 16
    }));
    assert!(f.iter().all(|x| x.handle != Some(0x0020)));
    assert_eq!(s.max_severity, Some(Severity::Medium));
    assert_eq!(out.len(), 3);
}

#[test]
fn defaults_flag_nothing_without_lists() {
    let chars = [Characteristic::new(
        SVC,
        CTRL,
        Properties::from_bits(0xFF),
    )];
    let mut out = Findings::<4>::new();
    let s = audit(&[SVC], &chars, &Policy::default(), &mut out);
    assert!(out.is_empty());
    assert_eq!(s.max_severity, None);
}

#[test]
fn findings_buffer_reuse() {
    let list = [CTRL];
    let policy = Policy::new().with_sensitive_characteristics(&list);
    let chars = [Characteristic::new(SVC, CTRL, Properties::from_bits(Properties::READ))];
    let mut out = Findings::<4>::new();
    let _ = audit(&[], &chars, &policy, &mut out);
    let _ = audit(&[], &chars, &policy, &mut out);
    assert_eq!(out.len(), 2);
    out.clear();
    assert!(out.is_empty());
}
