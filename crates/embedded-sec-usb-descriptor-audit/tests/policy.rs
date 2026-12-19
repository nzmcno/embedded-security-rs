//! Security review policy findings through the public API.

mod fixtures;

use embedded_sec_usb_descriptor_audit::{
    audit_configuration, AuditConfig, ClassPattern, ClassTriple, ConfigurationSummary,
    FindingKind, Findings, Policy, Severity, Speed, UsbClass,
};
use fixtures::{CDC_HID_CONFIG, DFU_RUNTIME_CONFIG, KEYBOARD_STORAGE_CONFIG, VENDOR_CONFIG};

fn audit(bytes: &[u8], policy: Policy<'_>) -> (ConfigurationSummary, Findings<32>) {
    let config = AuditConfig::new()
        .with_speed(Speed::Full)
        .with_policy(policy);
    let mut findings = Findings::new();
    let summary = audit_configuration(bytes, &config, &mut findings).unwrap();
    (summary, findings)
}

#[test]
fn keyboard_plus_storage_is_flagged_for_review() {
    let (s, f) = audit(&KEYBOARD_STORAGE_CONFIG, Policy::new());
    assert!(s.has_keyboard && s.has_mass_storage);
    let hit = f
        .iter()
        .find(|x| matches!(x.kind, FindingKind::KeyboardWithStorageOrCdc { .. }))
        .copied()
        .unwrap();
    assert_eq!(
        hit.kind,
        FindingKind::KeyboardWithStorageOrCdc {
            keyboard_interface: 0,
            other_interface: 1,
            other_class: UsbClass::MassStorage,
        }
    );
    assert_eq!(hit.severity(), Severity::Review);
    // Nothing else is wrong with this configuration.
    assert_eq!(f.len(), 1, "{f:?}");
}

#[test]
fn fully_allowlisted_combination_is_not_flagged() {
    let expected = [ClassPattern::exact(0x03, 0x01, 0x01), ClassPattern::class(0x08)];
    let (_, f) = audit(
        &KEYBOARD_STORAGE_CONFIG,
        Policy::new().with_expected_classes(&expected),
    );
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn partially_allowlisted_combination_is_flagged() {
    let expected = [ClassPattern::exact(0x03, 0x01, 0x01)];
    let (_, f) = audit(
        &KEYBOARD_STORAGE_CONFIG,
        Policy::new().with_expected_classes(&expected),
    );
    assert!(f.any(|k| matches!(k, FindingKind::KeyboardWithStorageOrCdc { .. })));
    assert!(f.any(|k| matches!(
        k,
        FindingKind::InterfaceNotAllowlisted {
            interface: 1,
            alternate: 0,
            class: ClassTriple {
                class: 0x08,
                subclass: 0x06,
                protocol: 0x50
            }
        }
    )));
}

#[test]
fn composite_review_can_be_disabled() {
    let mut policy = Policy::new();
    policy.review_keyboard_composite = false;
    let (_, f) = audit(&KEYBOARD_STORAGE_CONFIG, policy);
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn caller_designated_keyboard_with_cdc_is_flagged() {
    // Interface 2 is a non-boot HID interface whose report descriptor (analysed
    // elsewhere) contains a keyboard application collection.
    let keyboards = [2u8];
    let (s, f) = audit(
        &CDC_HID_CONFIG,
        Policy::new().with_keyboard_interfaces(&keyboards),
    );
    assert!(s.has_keyboard && s.has_cdc);
    assert!(f.any(|k| matches!(
        k,
        FindingKind::KeyboardWithStorageOrCdc {
            keyboard_interface: 2,
            other_interface: 0,
            other_class: UsbClass::CdcControl
        }
    )));
}

#[test]
fn cdc_with_non_keyboard_hid_is_not_flagged() {
    let (_, f) = audit(&CDC_HID_CONFIG, Policy::new());
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn dfu_interface_is_flagged_unless_expected() {
    let (s, f) = audit(&DFU_RUNTIME_CONFIG, Policy::new());
    assert!(s.has_dfu);
    assert!(f.iter().any(|x| x.offset == 9
        && matches!(
            x.kind,
            FindingKind::DfuInterface {
                interface: 0,
                class: ClassTriple {
                    class: 0xFE,
                    subclass: 0x01,
                    protocol: 0x01
                }
            }
        )));

    let expected = [ClassPattern::class_subclass(0xFE, 0x01)];
    let (_, f2) = audit(
        &DFU_RUNTIME_CONFIG,
        Policy::new().with_expected_classes(&expected),
    );
    assert!(f2.is_empty(), "{f2:?}");
}

#[test]
fn vendor_specific_interface_is_flagged() {
    let (s, f) = audit(&VENDOR_CONFIG, Policy::new());
    assert!(s.has_vendor_specific);
    assert!(f.any(|k| matches!(
        k,
        FindingKind::VendorSpecificInterface {
            interface: 0,
            alternate: 0,
            ..
        }
    )));
    assert_eq!(f.max_severity(), Some(Severity::Review));

    let mut quiet = Policy::new();
    quiet.review_vendor_specific = false;
    let (_, f2) = audit(&VENDOR_CONFIG, quiet);
    assert!(f2.is_empty());
}

#[test]
fn unassigned_class_code_is_info() {
    let mut blob = VENDOR_CONFIG;
    blob[14] = 0x04; // bInterfaceClass 0x04 is unassigned
    let (_, f) = audit(&blob, Policy::new());
    assert!(f.iter().any(|x| matches!(
        x.kind,
        FindingKind::UnassignedClassCode {
            interface: 0,
            class: 0x04
        }
    ) && x.severity() == Severity::Info));
}
