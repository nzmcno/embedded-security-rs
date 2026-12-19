//! Integration tests through the public API only. Payloads are synthetic.

use embedded_sec_ble_ad_analysis::beacon::{EddystoneFrame, IBeacon, NearMiss};
use embedded_sec_ble_ad_analysis::{
    analyze, iter_ad, AdData, AdEnd, AdType, Beacon, DecodeError, FindingKind, Findings,
    ParseError, PayloadKind, Severity, Uuid, EXTENDED_MAX_LEN, LEGACY_MAX_LEN,
};

/// Synthetic iBeacon-layout payload: Flags 0x06 + manufacturer data.
fn ibeacon_adv() -> [u8; 30] {
    let mut p = [0u8; 30];
    // Flags
    p[0] = 0x02;
    p[1] = 0x01;
    p[2] = 0x06;
    // Manufacturer data: len 0x1A, type 0xFF, 4C 00 02 15, UUID, major, minor, power
    p[3] = 0x1A;
    p[4] = 0xFF;
    p[5] = 0x4C;
    p[6] = 0x00;
    p[7] = 0x02;
    p[8] = 0x15;
    // UUID 00..0F
    for (i, b) in p[9..25].iter_mut().enumerate() {
        *b = i as u8;
    }
    p[25] = 0x12;
    p[26] = 0x34; // major 0x1234
    p[27] = 0x56;
    p[28] = 0x78; // minor 0x5678
    p[29] = 0xBF; // -65 dBm
    p
}

#[test]
fn ibeacon_end_to_end() {
    let p = ibeacon_adv();
    assert_eq!(p.len(), 30);
    let mut f = Findings::<8>::new();
    let s = analyze(&p, PayloadKind::Legacy, &mut f);
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(s.structures, 2);
    assert_eq!(s.beacon_count, 1);
    let Some(Beacon::IBeacon(b)) = s.beacon else {
        panic!("expected iBeacon");
    };
    let expected: IBeacon = b;
    assert_eq!(expected.proximity_uuid, 0x0001_0203_0405_0607_0809_0A0B_0C0D_0E0F);
    assert_eq!(expected.major, 0x1234);
    assert_eq!(expected.minor, 0x5678);
    assert_eq!(expected.measured_power, -65);
}

#[test]
fn summary_debug_does_not_print_beacon_identifiers() {
    let p = ibeacon_adv();
    let mut f = Findings::<8>::new();
    let s = analyze(&p, PayloadKind::Legacy, &mut f);
    let text = std::format!("{s:?}");
    // Placeholders and the non-identifying measured power are printed.
    assert!(text.contains("proximity_uuid: <16 octets>"), "{text}");
    assert!(text.contains("measured_power: -65"), "{text}");
    // major 0x1234 = 4660, minor 0x5678 = 22136; neither may appear in
    // decimal or hex.
    for needle in ["4660", "22136", "1234", "5678"] {
        assert!(!text.contains(needle), "{needle} leaked in {text}");
    }
}

#[test]
fn eddystone_url_with_uuid_list() {
    // 03 03 AA FE | 09 16 AA FE 10 EB 02 'x' '.' 't'
    let p = [
        0x03, 0x03, 0xAA, 0xFE, 0x09, 0x16, 0xAA, 0xFE, 0x10, 0xEB, 0x02, b'x', b'.', b't',
    ];
    let mut f = Findings::<8>::new();
    let s = analyze(&p, PayloadKind::Legacy, &mut f);
    assert!(f.is_empty(), "{f:?}");
    match s.beacon {
        Some(Beacon::Eddystone(EddystoneFrame::Url {
            tx_power_0m,
            encoded,
            ..
        })) => {
            assert_eq!(tx_power_0m, -21);
            assert_eq!(encoded, b"x.t");
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn ibeacon_near_miss_is_not_classified() {
    let p = ibeacon_adv();
    // Drop the measured power octet: length 0x19.
    let mut q = [0u8; 29];
    q.copy_from_slice(&p[..29]);
    q[3] = 0x19;
    let mut f = Findings::<8>::new();
    let s = analyze(&q, PayloadKind::Legacy, &mut f);
    assert!(s.beacon.is_none());
    assert!(f.contains(&FindingKind::BeaconNearMiss(NearMiss::IBeaconLength {
        len: 22
    })));
}

#[test]
fn uuid_list_remainder_reported() {
    let p = [0x04, 0x03, 0x0F, 0x18, 0x0A];
    let mut f = Findings::<8>::new();
    let s = analyze(&p, PayloadKind::Legacy, &mut f);
    assert!(s.well_formed);
    assert!(f.contains(&FindingKind::InvalidField(DecodeError::NotMultiple {
        ad_type: AdType::CompleteUuids16,
        len: 3,
        element: 2,
    })));
    assert_eq!(f.max_severity(), Some(Severity::Low));
}

#[test]
fn invalid_utf8_name_reported_not_panicked() {
    let p = [0x04, 0x09, 0xFF, 0xFE, 0xFD];
    let mut f = Findings::<8>::new();
    let s = analyze(&p, PayloadKind::Legacy, &mut f);
    assert!(s.local_name.is_none());
    assert!(f.contains(&FindingKind::InvalidField(DecodeError::InvalidUtf8 {
        ad_type: AdType::CompleteLocalName,
        valid_up_to: 0,
    })));
}

#[test]
fn nonzero_padding_reported() {
    let p = [0x02, 0x01, 0x06, 0x00, 0x00, 0x01];
    let mut f = Findings::<8>::new();
    let s = analyze(&p, PayloadKind::Legacy, &mut f);
    assert_eq!(s.significant_len, 3);
    assert!(f.contains(&FindingKind::NonZeroPadding));
}

#[test]
fn truncated_reported() {
    let p = [0x02, 0x01, 0x06, 0x03];
    let mut f = Findings::<8>::new();
    let s = analyze(&p, PayloadKind::Legacy, &mut f);
    assert!(!s.well_formed);
    assert!(f.contains(&FindingKind::Malformed(ParseError::Truncated { offset: 3 })));
}

#[test]
fn boundaries_extended() {
    for len in [0usize, 1, LEGACY_MAX_LEN, EXTENDED_MAX_LEN - 1, EXTENDED_MAX_LEN, EXTENDED_MAX_LEN + 1] {
        let buf = [0u8; EXTENDED_MAX_LEN + 1];
        let p = &buf[..len];
        let mut f = Findings::<4>::new();
        let s = analyze(p, PayloadKind::Extended, &mut f);
        assert!(s.analyzed_len <= EXTENDED_MAX_LEN);
        let too_long = f.contains(&FindingKind::PayloadTooLong {
            len,
            max: EXTENDED_MAX_LEN,
        });
        assert_eq!(too_long, len > EXTENDED_MAX_LEN);
    }
}

#[test]
fn iterator_and_decode_compose() {
    let p = [0x02, 0x0A, 0x08, 0x03, 0x19, 0xC1, 0x03, 0x02, 0x42, 0x00];
    let mut it = iter_ad(&p);
    let tx = it.next().unwrap().unwrap().decode().unwrap();
    assert_eq!(tx, AdData::TxPowerLevel(8));
    let app = it.next().unwrap().unwrap().decode().unwrap();
    assert_eq!(app, AdData::Appearance(0x03C1));
    let unk = it.next().unwrap().unwrap();
    assert_eq!(unk.ad_type(), AdType::Unknown(0x42));
    assert!(it.next().is_none());
    assert_eq!(it.end(), Some(AdEnd::EndOfPayload));
}

#[test]
fn uuid_display_and_base() {
    assert_eq!(std::format!("{}", Uuid::Uuid16(0xFEAA)), "0xFEAA");
    assert!(Uuid::Uuid16(0xFEAA).same_as(Uuid::Uuid32(0x0000_FEAA)));
}
