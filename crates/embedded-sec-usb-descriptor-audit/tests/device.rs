//! Device descriptor audit through the public API.

mod fixtures;

use embedded_sec_usb_descriptor_audit::{
    audit_device, AuditConfig, ClassPattern, Error, FindingKind, Findings, Policy, Severity,
    Speed, StringField,
};
use fixtures::DEVICE_FS;

fn run(bytes: &[u8], config: &AuditConfig<'_>) -> (Result<(), Error>, Findings<16>) {
    let mut findings = Findings::new();
    let result = audit_device(bytes, config, &mut findings).map(|_| ());
    (result, findings)
}

#[test]
fn valid_full_speed_device_has_no_findings() {
    let config = AuditConfig::new()
        .with_speed(Speed::Full)
        .with_max_string_index(2);
    let mut findings: Findings<16> = Findings::new();
    let d = audit_device(&DEVICE_FS, &config, &mut findings).unwrap();
    assert!(findings.is_empty(), "{findings:?}");
    assert_eq!(d.bcd_usb, 0x0200);
    assert_eq!(d.max_packet_size0, 64);
    assert_eq!(d.num_configurations, 1);
}

#[test]
fn seventeen_bytes_is_truncated_error() {
    let (r, f) = run(&DEVICE_FS[..17], &AuditConfig::new());
    assert_eq!(
        r,
        Err(Error::Truncated {
            needed: 18,
            available: 17
        })
    );
    assert!(f.is_empty());
}

#[test]
fn empty_input_is_truncated_error() {
    let (r, _) = run(&[], &AuditConfig::new());
    assert_eq!(
        r,
        Err(Error::Truncated {
            needed: 18,
            available: 0
        })
    );
}

#[test]
fn wrong_type_is_error() {
    let mut d = DEVICE_FS;
    d[1] = 0x02;
    let (r, _) = run(&d, &AuditConfig::new());
    assert_eq!(
        r,
        Err(Error::WrongDescriptorType {
            expected: 0x01,
            found: 0x02
        })
    );
}

#[test]
fn short_blength_is_reported() {
    let mut d = DEVICE_FS;
    d[0] = 17;
    let (r, f) = run(&d, &AuditConfig::new());
    assert!(r.is_ok());
    assert!(f.any(|k| matches!(
        k,
        FindingKind::DescriptorShorterThanStandard {
            length: 17,
            minimum: 18,
            ..
        }
    )));
    assert_eq!(f.max_severity(), Some(Severity::Error));
}

#[test]
fn trailing_bytes_are_info() {
    let mut buf = [0u8; 20];
    buf[..18].copy_from_slice(&DEVICE_FS);
    let (_, f) = run(&buf, &AuditConfig::new());
    assert!(f.any(|k| matches!(k, FindingKind::TrailingBytes { count: 2 })));
    assert_eq!(f.max_severity(), Some(Severity::Info));
}

#[test]
fn superspeed_exponent_with_usb2_bcd_is_mismatch() {
    let mut d = DEVICE_FS;
    d[7] = 9; // bMaxPacketSize0 exponent 9, but bcdUSB stays 0x0200
    let (_, f) = run(&d, &AuditConfig::new());
    assert!(f.any(|k| matches!(
        k,
        FindingKind::MaxPacketSize0BcdMismatch {
            value: 9,
            bcd_usb: 0x0200
        }
    )));
    // Without a speed, 9 itself is an acceptable value.
    assert!(!f.any(|k| matches!(k, FindingKind::InvalidMaxPacketSize0 { .. })));
}

#[test]
fn superspeed_device_is_clean() {
    let mut d = DEVICE_FS;
    d[2] = 0x20; // bcdUSB 0x0320
    d[3] = 0x03;
    d[7] = 9; // 2^9 = 512
    let (_, f) = run(&d, &AuditConfig::new().with_speed(Speed::Super));
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn high_speed_with_usb11_bcd_is_mismatch() {
    let mut d = DEVICE_FS;
    d[2] = 0x10; // bcdUSB 0x0110
    d[3] = 0x01;
    let (_, f) = run(&d, &AuditConfig::new().with_speed(Speed::High));
    assert!(f.any(|k| matches!(
        k,
        FindingKind::BcdUsbSpeedMismatch {
            bcd_usb: 0x0110,
            speed: Speed::High
        }
    )));
    // MPS0 64 is correct at high speed.
    assert!(!f.any(|k| matches!(k, FindingKind::InvalidMaxPacketSize0 { .. })));
}

#[test]
fn low_speed_requires_mps0_8() {
    let (_, f) = run(&DEVICE_FS, &AuditConfig::new().with_speed(Speed::Low));
    assert!(f.any(|k| matches!(
        k,
        FindingKind::InvalidMaxPacketSize0 {
            value: 64,
            speed: Some(Speed::Low)
        }
    )));
}

#[test]
fn invalid_mps0_without_speed() {
    let mut d = DEVICE_FS;
    d[7] = 0;
    let (_, f) = run(&d, &AuditConfig::new());
    assert!(f.any(|k| matches!(
        k,
        FindingKind::InvalidMaxPacketSize0 {
            value: 0,
            speed: None
        }
    )));
}

#[test]
fn non_bcd_version_is_reported() {
    let mut d = DEVICE_FS;
    d[2] = 0x0A; // bcdUSB 0x020A: low nibble A is not a decimal digit
    let (_, f) = run(&d, &AuditConfig::new());
    assert!(f.any(|k| matches!(k, FindingKind::InvalidBcdUsb { bcd_usb: 0x020A })));
}

#[test]
fn zero_configurations_is_reported() {
    let mut d = DEVICE_FS;
    d[17] = 0;
    let (_, f) = run(&d, &AuditConfig::new());
    assert!(f.any(|k| matches!(k, FindingKind::NoConfigurations)));
}

#[test]
fn string_index_out_of_range() {
    let mut d = DEVICE_FS;
    d[14] = 5; // iManufacturer 5
    let (_, f) = run(&d, &AuditConfig::new().with_max_string_index(3));
    assert!(f.any(|k| matches!(
        k,
        FindingKind::StringIndexOutOfRange {
            field: StringField::Manufacturer,
            index: 5,
            max: 3
        }
    )));
    // Boundary: index == max is fine (iProduct 2, max 2).
    let (_, f2) = run(&DEVICE_FS, &AuditConfig::new().with_max_string_index(2));
    assert!(f2.is_empty());
    // Index 0 never triggers, even with max 0.
    let mut d0 = DEVICE_FS;
    d0[14] = 0;
    d0[15] = 0;
    let (_, f3) = run(&d0, &AuditConfig::new().with_max_string_index(0));
    assert!(f3.is_empty(), "{f3:?}");
}

#[test]
fn vendor_specific_device_review_and_allowlist() {
    let mut d = DEVICE_FS;
    d[4] = 0xFF; // bDeviceClass vendor specific
    let (_, f) = run(&d, &AuditConfig::new());
    assert!(f.any(|k| matches!(k, FindingKind::VendorSpecificDevice { .. })));
    assert_eq!(f.max_severity(), Some(Severity::Review));

    let allow = [ClassPattern::class(0xFF)];
    let config = AuditConfig::new().with_policy(Policy::new().with_expected_classes(&allow));
    let (_, f2) = run(&d, &config);
    assert!(f2.is_empty());
}
