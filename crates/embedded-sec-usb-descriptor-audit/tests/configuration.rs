//! Configuration blob audit (chapter 9 structure checks) through the public API.

mod fixtures;

use embedded_sec_usb_descriptor_audit::{
    audit_configuration, descriptors, AuditConfig, ConfigurationSummary, DescriptorType,
    DescriptorView, Error, FindingKind, Findings, Severity, Speed, StringField, TransferType,
};
use fixtures::{
    set_total_length, ALTERNATES_CONFIG, CDC_HID_CONFIG, KEYBOARD_CONFIG,
    KEYBOARD_STORAGE_CONFIG, VENDOR_CONFIG,
};

fn audit(bytes: &[u8], config: &AuditConfig<'_>) -> (ConfigurationSummary, Findings<32>) {
    let mut findings = Findings::new();
    let summary = audit_configuration(bytes, config, &mut findings).unwrap();
    (summary, findings)
}

fn full_speed() -> AuditConfig<'static> {
    AuditConfig::new().with_speed(Speed::Full)
}

#[test]
fn keyboard_configuration_is_clean() {
    let (s, f) = audit(&KEYBOARD_CONFIG, &full_speed());
    assert!(f.is_empty(), "{f:?}");
    assert!(s.complete);
    assert_eq!(s.header.total_length, 34);
    assert_eq!(s.interface_descriptors, 1);
    assert_eq!(s.endpoints, 1);
    assert!(s.has_keyboard);
    assert!(!s.has_mass_storage);
}

#[test]
fn cdc_hid_configuration_has_no_structural_findings() {
    let (s, f) = audit(&CDC_HID_CONFIG, &full_speed());
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(s.interface_associations, 1);
    assert_eq!(s.distinct_interfaces, 3);
    assert_eq!(s.endpoints, 4);
    // CS header + HID descriptor.
    assert_eq!(s.other_descriptors, 2);
    assert!(s.has_cdc && s.has_hid);
    // Interface 2 is HID but not a boot keyboard; nothing designates it.
    assert!(!s.has_keyboard);
}

#[test]
fn same_endpoint_in_two_alternates_is_not_duplicate() {
    let (s, f) = audit(&ALTERNATES_CONFIG, &full_speed());
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(s.interface_descriptors, 3);
    assert_eq!(s.distinct_interfaces, 1);
}

#[test]
fn iterator_walks_every_descriptor_with_typed_views() {
    let mut kinds = [DescriptorType::Unknown(0); 4];
    let mut n = 0;
    let mut last_offset: Option<usize> = None;
    for item in descriptors(&KEYBOARD_CONFIG) {
        let raw = item.unwrap();
        if let Some(prev) = last_offset {
            assert!(raw.offset() > prev);
        }
        last_offset = Some(raw.offset());
        kinds[n] = raw.descriptor_type();
        n += 1;
        if let Ok(DescriptorView::Endpoint(e)) = raw.view() {
            assert_eq!(e.transfer_type(), TransferType::Interrupt);
            assert_eq!(e.max_packet_bytes(), 8);
        }
    }
    assert_eq!(n, 4);
    assert_eq!(
        kinds,
        [
            DescriptorType::Configuration,
            DescriptorType::Interface,
            DescriptorType::Hid,
            DescriptorType::Endpoint
        ]
    );
}

#[test]
fn header_errors() {
    let mut f: Findings<4> = Findings::new();
    assert_eq!(
        audit_configuration(&KEYBOARD_CONFIG[..8], &AuditConfig::new(), &mut f),
        Err(Error::Truncated {
            needed: 9,
            available: 8
        })
    );
    assert_eq!(
        audit_configuration(&KEYBOARD_CONFIG[9..], &AuditConfig::new(), &mut f),
        Err(Error::WrongDescriptorType {
            expected: 0x02,
            found: 0x04
        })
    );
    assert!(f.is_empty());
}

#[test]
fn total_length_exceeds_input() {
    let mut blob = KEYBOARD_CONFIG;
    set_total_length(&mut blob, 40);
    let (s, f) = audit(&blob, &full_speed());
    assert!(f.any(|k| matches!(
        k,
        FindingKind::TotalLengthExceedsInput {
            declared: 40,
            available: 34
        }
    )));
    assert!(s.complete);
}

#[test]
fn total_length_shorter_than_input_limits_walk() {
    let mut blob = [0u8; 36];
    blob[..34].copy_from_slice(&KEYBOARD_CONFIG);
    blob[34] = 0x00; // would be bLength 0 if it were walked
    let (s, f) = audit(&blob, &full_speed());
    assert!(f.any(|k| matches!(
        k,
        FindingKind::TotalLengthShorterThanInput {
            declared: 34,
            available: 36
        }
    )));
    assert!(!f.any(|k| matches!(k, FindingKind::DescriptorLengthTooSmall { .. })));
    assert!(s.complete);
}

#[test]
fn total_length_below_header_walks_everything() {
    let mut blob = KEYBOARD_CONFIG;
    set_total_length(&mut blob, 4);
    let (s, f) = audit(&blob, &full_speed());
    assert!(f.any(|k| matches!(k, FindingKind::TotalLengthTooSmall { declared: 4 })));
    assert_eq!(s.descriptors, 4);
}

#[test]
fn interface_count_mismatch() {
    let mut blob = KEYBOARD_CONFIG;
    blob[4] = 2; // bNumInterfaces 2, only interface 0 present
    let (s, f) = audit(&blob, &full_speed());
    assert!(f.any(|k| matches!(
        k,
        FindingKind::InterfaceCountMismatch {
            declared: 2,
            found: 1
        }
    )));
    assert_eq!(s.distinct_interfaces, 1);
}

#[test]
fn interface_number_out_of_range() {
    let mut blob = KEYBOARD_CONFIG;
    blob[11] = 1; // bInterfaceNumber 1 with bNumInterfaces 1
    let (_, f) = audit(&blob, &full_speed());
    assert!(f.any(|k| matches!(
        k,
        FindingKind::InterfaceNumberOutOfRange {
            interface: 1,
            declared: 1
        }
    )));
}

#[test]
fn endpoint_count_mismatch() {
    let mut blob = KEYBOARD_CONFIG;
    blob[13] = 2; // bNumEndpoints 2, one endpoint follows
    let (_, f) = audit(&blob, &full_speed());
    assert!(f.iter().any(|x| x.offset == 9
        && matches!(
            x.kind,
            FindingKind::EndpointCountMismatch {
                interface: 0,
                alternate: 0,
                declared: 2,
                found: 1
            }
        )));
}

#[test]
fn endpoint_zero_and_reserved_address_bits() {
    let mut blob = KEYBOARD_CONFIG;
    blob[29] = 0x80; // EP address: number 0, IN
    let (_, f) = audit(&blob, &full_speed());
    assert!(f.any(|k| matches!(k, FindingKind::EndpointNumberZero { address: 0x80 })));

    let mut blob2 = KEYBOARD_CONFIG;
    blob2[29] = 0x91; // reserved bit 4 set
    let (_, f2) = audit(&blob2, &full_speed());
    assert!(f2.any(|k| matches!(
        k,
        FindingKind::ReservedEndpointAddressBits { address: 0x91 }
    )));
}

#[test]
fn duplicate_endpoint_across_interfaces() {
    let mut blob = KEYBOARD_STORAGE_CONFIG;
    blob[52] = 0x81; // mass-storage IN endpoint reuses keyboard's 0x81
    let (_, f) = audit(&blob, &full_speed());
    assert!(f.iter().any(|x| x.offset == 50
        && matches!(
            x.kind,
            FindingKind::DuplicateEndpointAddress {
                address: 0x81,
                interface: 1
            }
        )));
}

#[test]
fn bulk_512_is_invalid_at_full_speed_but_valid_at_high_speed() {
    let mut blob = VENDOR_CONFIG;
    blob[22] = 0x00; // EP 0x01 wMaxPacketSize 0x0200 = 512
    blob[23] = 0x02;
    blob[29] = 0x00; // EP 0x81 wMaxPacketSize 512
    blob[30] = 0x02;
    let (_, f) = audit(&blob, &full_speed());
    assert!(f.any(|k| matches!(
        k,
        FindingKind::InvalidMaxPacketSize {
            address: 0x01,
            transfer: TransferType::Bulk,
            speed: Some(Speed::Full),
            size: 512
        }
    )));
    let (_, f_hs) = audit(&blob, &AuditConfig::new().with_speed(Speed::High));
    assert!(!f_hs.any(|k| matches!(k, FindingKind::InvalidMaxPacketSize { .. })));
}

#[test]
fn bulk_at_low_speed_is_not_allowed() {
    let (_, f) = audit(&VENDOR_CONFIG, &AuditConfig::new().with_speed(Speed::Low));
    assert!(f.any(|k| matches!(
        k,
        FindingKind::TransferTypeNotAllowedAtSpeed {
            transfer: TransferType::Bulk,
            speed: Speed::Low,
            ..
        }
    )));
}

#[test]
fn reserved_max_packet_bits() {
    let mut blob = KEYBOARD_CONFIG;
    blob[32] = 0x20; // wMaxPacketSize high byte: bit 13 set
    let (_, f) = audit(&blob, &full_speed());
    assert!(f.any(|k| matches!(k, FindingKind::ReservedMaxPacketBits { raw: 0x2008, .. })));
}

#[test]
fn interrupt_interval_checks() {
    let mut blob = KEYBOARD_CONFIG;
    blob[33] = 0; // bInterval 0
    let (_, f) = audit(&blob, &full_speed());
    assert!(f.any(|k| matches!(k, FindingKind::InvalidInterval { interval: 0, .. })));

    let mut blob_hs = KEYBOARD_CONFIG;
    blob_hs[33] = 17; // high-speed interrupt allows 1..=16
    let (_, f_hs) = audit(&blob_hs, &AuditConfig::new().with_speed(Speed::High));
    assert!(f_hs.any(|k| matches!(
        k,
        FindingKind::InvalidInterval {
            interval: 17,
            speed: Some(Speed::High),
            ..
        }
    )));
    // 16 is the inclusive maximum.
    blob_hs[33] = 16;
    let (_, f_hs16) = audit(&blob_hs, &AuditConfig::new().with_speed(Speed::High));
    assert!(!f_hs16.any(|k| matches!(k, FindingKind::InvalidInterval { .. })));
}

#[test]
fn zero_length_descriptor_stops_walk() {
    let mut blob = KEYBOARD_CONFIG;
    blob[18] = 0x00; // HID descriptor bLength 0
    let (s, f) = audit(&blob, &full_speed());
    assert!(f
        .iter()
        .any(|x| x.offset == 18 && matches!(x.kind, FindingKind::DescriptorLengthTooSmall { length: 0 })));
    assert!(!s.complete);
    // Counts that depend on a complete walk are not reported.
    assert!(!f.any(|k| matches!(k, FindingKind::EndpointCountMismatch { .. })));
    assert!(!f.any(|k| matches!(k, FindingKind::InterfaceCountMismatch { .. })));
}

#[test]
fn overrunning_descriptor_stops_walk() {
    let mut blob = KEYBOARD_CONFIG;
    blob[27] = 0x09; // endpoint claims 9 bytes, only 7 remain
    let (s, f) = audit(&blob, &full_speed());
    assert!(f.any(|k| matches!(
        k,
        FindingKind::DescriptorTruncated {
            length: 9,
            available: 7
        }
    )));
    assert!(!s.complete);
}

#[test]
fn short_interface_descriptor_is_reported() {
    // Configuration + a 3-byte "interface" + padding descriptor.
    let blob = [
        0x09, 0x02, 0x0E, 0x00, 0x00, 0x01, 0x00, 0x80, 0x32, // config, total 14, 0 ifaces
        0x03, 0x04, 0x00, // interface with bLength 3 (minimum 9)
        0x02, 0x24, // empty class-specific descriptor
    ];
    let (s, f) = audit(&blob, &full_speed());
    assert!(f.any(|k| matches!(
        k,
        FindingKind::DescriptorShorterThanStandard {
            descriptor_type: DescriptorType::Interface,
            length: 3,
            minimum: 9
        }
    )));
    assert_eq!(s.interface_descriptors, 0);
    // Class-specific descriptors need 3 bytes.
    assert!(f.any(|k| matches!(
        k,
        FindingKind::DescriptorShorterThanStandard {
            descriptor_type: DescriptorType::ClassSpecificInterface,
            length: 2,
            ..
        }
    )));
}

#[test]
fn misplaced_device_descriptor() {
    let mut blob = [0u8; 52];
    blob[..34].copy_from_slice(&KEYBOARD_CONFIG);
    blob[34..].copy_from_slice(&fixtures::DEVICE_FS);
    set_total_length(&mut blob, 52);
    let (_, f) = audit(&blob, &full_speed());
    assert!(f.iter().any(|x| x.offset == 34
        && matches!(
            x.kind,
            FindingKind::UnexpectedDescriptorType {
                descriptor_type: DescriptorType::Device
            }
        )));
}

#[test]
fn configuration_header_attribute_checks() {
    let mut blob = KEYBOARD_CONFIG;
    blob[5] = 0; // bConfigurationValue 0
    blob[7] = 0x01; // D7 clear, reserved D0 set
    let (_, f) = audit(&blob, &full_speed());
    assert!(f.any(|k| matches!(k, FindingKind::ConfigurationValueZero)));
    assert!(f.any(|k| matches!(
        k,
        FindingKind::ReservedConfigurationAttributes { attributes: 0x01 }
    )));
    assert_eq!(f.max_severity(), Some(Severity::Warning));
}

#[test]
fn interface_string_index_checked() {
    let mut blob = KEYBOARD_CONFIG;
    blob[17] = 5; // iInterface 5
    let (_, f) = audit(&blob, &full_speed().with_max_string_index(3));
    assert!(f.any(|k| matches!(
        k,
        FindingKind::StringIndexOutOfRange {
            field: StringField::Interface,
            index: 5,
            max: 3
        }
    )));
}

#[test]
fn alternate_without_default_and_duplicate_default() {
    let mut alt_first = ALTERNATES_CONFIG;
    alt_first[12] = 3; // first interface descriptor becomes alt 3
    let (_, f) = audit(&alt_first, &full_speed());
    assert!(f.any(|k| matches!(
        k,
        FindingKind::AlternateWithoutDefault {
            interface: 0,
            alternate: 3
        }
    )));

    let mut dup = ALTERNATES_CONFIG;
    dup[21] = 0; // second interface descriptor becomes alt 0 again
    let (_, f2) = audit(&dup, &full_speed());
    assert!(f2.any(|k| matches!(k, FindingKind::DuplicateInterface { interface: 0 })));
}

#[test]
fn interface_association_checks() {
    let mut empty = CDC_HID_CONFIG;
    empty[12] = 0; // bInterfaceCount 0
    let (_, f) = audit(&empty, &full_speed());
    assert!(f.any(|k| matches!(
        k,
        FindingKind::InterfaceAssociationEmpty { first_interface: 0 }
    )));

    let mut range = CDC_HID_CONFIG;
    range[12] = 4; // 0 + 4 > bNumInterfaces 3
    let (_, f2) = audit(&range, &full_speed());
    assert!(f2.any(|k| matches!(
        k,
        FindingKind::InterfaceAssociationOutOfRange {
            first_interface: 0,
            interface_count: 4,
            declared: 3
        }
    )));

    let mut first = CDC_HID_CONFIG;
    first[11] = 1; // bFirstInterface 1 but interface 0 follows
    let (_, f3) = audit(&first, &full_speed());
    assert!(f3.any(|k| matches!(
        k,
        FindingKind::InterfaceAssociationMismatch {
            first_interface: 1,
            found: Some(0)
        }
    )));
}

#[test]
fn findings_capacity_exhaustion_is_counted() {
    let mut blob = KEYBOARD_CONFIG;
    blob[5] = 0; // ConfigurationValueZero
    blob[7] = 0x00; // ReservedConfigurationAttributes
    blob[4] = 3; // InterfaceCountMismatch
    let mut findings: Findings<1> = Findings::new();
    let summary = audit_configuration(&blob, &full_speed(), &mut findings).unwrap();
    assert_eq!(findings.len(), 1);
    assert!(findings.dropped() >= 2);
    assert!(summary.complete);
}

#[test]
fn unknown_descriptor_type_is_preserved() {
    let mut blob = [0u8; 37];
    blob[..34].copy_from_slice(&KEYBOARD_CONFIG);
    blob[34..].copy_from_slice(&[0x03, 0x77, 0xAB]); // unknown type 0x77
    set_total_length(&mut blob, 37);
    let (s, f) = audit(&blob, &full_speed());
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(s.other_descriptors, 2);
    let last = descriptors(&blob).last().unwrap().unwrap();
    assert_eq!(last.descriptor_type(), DescriptorType::Unknown(0x77));
    assert_eq!(last.body(), &[0xAB]);
}
