//! Integration tests through the public API.
//!
//! All values are synthetic and hand-built; no real tag dumps. BCC values are
//! derived in comments (XOR of the four UID CLn bytes).

use embedded_sec_rfid_format_inspect::{
    assess, parse_ats, Atqa, CascadeLevel, Error, FamilyHint, FindingClass, FindingKind,
    Findings, Sak, Severity, TypeAObservation, Uid, UidSize,
};

/// Synthetic double-size UID 04 A1 B2 C3 D4 E5 F6 and its cascade levels.
/// CL1 = 88 04 A1 B2, BCC = 88^04^A1^B2: 88^04=8C, 8C^A1=2D, 2D^B2=9F.
/// CL2 = C3 D4 E5 F6, BCC = C3^D4^E5^F6: C3^D4=17, 17^E5=F2, F2^F6=04.
const UID7: [u8; 7] = [0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6];

fn levels7() -> [CascadeLevel; 2] {
    [
        CascadeLevel::new([0x88, 0x04, 0xA1, 0xB2], 0x9F),
        CascadeLevel::new([0xC3, 0xD4, 0xE5, 0xF6], 0x04),
    ]
}

fn run(obs: &TypeAObservation<'_>) -> Findings<32> {
    let mut f = Findings::new();
    let _ = assess(obs, &mut f);
    f
}

#[test]
fn classic_class_card_gets_legacy_advisory() {
    let mut obs = TypeAObservation::new();
    obs.atqa = Some(Atqa::from_u16(0x0004));
    obs.sak = Some(Sak::from_byte(0x08));
    obs.uid = Some(Uid::new(&[0x08, 0x11, 0x22, 0x33]).unwrap());
    let f = run(&obs);
    assert!(f.contains(FindingKind::UidRandomId));
    assert!(f.contains(FindingKind::FamilyIdentified {
        hint: FamilyHint::MifareClassic1k
    }));
    let legacy = FindingKind::LegacyProprietaryCrypto {
        hint: FamilyHint::MifareClassic1k,
    };
    assert!(f.contains(legacy));
    assert_eq!(legacy.class(), FindingClass::Advisory);
    assert!(legacy.is_heuristic());
    assert!(f.iter().all(|k| k.class() != FindingClass::Malformed));
    assert_eq!(f.max_severity(), Some(Severity::Medium));
}

#[test]
fn type2_platform_with_valid_cascade_levels() {
    let levels = levels7();
    let mut obs = TypeAObservation::new();
    obs.atqa = Some(Atqa::from_u16(0x0044));
    obs.sak = Some(Sak::from_byte(0x00));
    obs.uid = Some(Uid::new(&UID7).unwrap());
    obs.cascade_levels = &levels;
    let mut f: Findings<16> = Findings::new();
    let summary = assess(&obs, &mut f);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f.contains(FindingKind::FamilyIdentified {
        hint: FamilyHint::Type2Platform
    }));
    assert_eq!(summary.atqa_uid_size, Some(UidSize::Double));
    assert_eq!(summary.iso14443_4, Some(false));
    assert_eq!(summary.uid.map(|u| u.len()), Some(7));
}

#[test]
fn uid_assembled_from_levels_when_not_supplied() {
    let levels = levels7();
    let mut obs = TypeAObservation::new();
    obs.cascade_levels = &levels;
    let mut f: Findings<8> = Findings::new();
    let summary = assess(&obs, &mut f);
    assert_eq!(summary.uid, Some(Uid::new(&UID7).unwrap()));
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn uid_length_mismatch_with_atqa() {
    let mut obs = TypeAObservation::new();
    obs.atqa = Some(Atqa::from_u16(0x0044)); // double size → 7 bytes
    obs.uid = Some(Uid::new(&[0x01, 0x02, 0x03, 0x04]).unwrap());
    assert!(run(&obs).contains(FindingKind::UidLengthMismatch {
        expected: 7,
        actual: 4
    }));
}

#[test]
fn bad_bcc_is_reported_per_level() {
    let mut levels = levels7();
    levels[1] = CascadeLevel::new([0xC3, 0xD4, 0xE5, 0xF6], 0x05); // correct is 0x04
    let mut obs = TypeAObservation::new();
    obs.cascade_levels = &levels;
    let f = run(&obs);
    assert!(f.contains(FindingKind::BccMismatch { level: 2 }));
    assert!(!f.contains(FindingKind::BccMismatch { level: 1 }));
}

#[test]
fn supplied_uid_differs_from_levels() {
    let levels = levels7();
    let mut obs = TypeAObservation::new();
    obs.uid = Some(Uid::new(&[0x04, 0, 0, 0, 0, 0, 0]).unwrap());
    obs.cascade_levels = &levels;
    assert!(run(&obs).contains(FindingKind::CascadeLevelsUidMismatch));
}

#[test]
fn level_count_vs_atqa() {
    let levels = levels7();
    let mut obs = TypeAObservation::new();
    obs.atqa = Some(Atqa::from_u16(0x0004)); // single size
    obs.cascade_levels = &levels;
    let f = run(&obs);
    assert!(f.contains(FindingKind::CascadeLevelsAtqaMismatch));
    assert!(f.contains(FindingKind::UidLengthMismatch {
        expected: 4,
        actual: 7
    }));
}

#[test]
fn missing_cascade_tag_and_bad_count() {
    // Level 1 lacks CT; BCC 04^A1^B2^C3: 04^A1=A5, A5^B2=17, 17^C3=D4.
    let levels = [
        CascadeLevel::new([0x04, 0xA1, 0xB2, 0xC3], 0xD4),
        CascadeLevel::new([0xC3, 0xD4, 0xE5, 0xF6], 0x04),
    ];
    let mut obs = TypeAObservation::new();
    obs.cascade_levels = &levels;
    let mut f: Findings<8> = Findings::new();
    let summary = assess(&obs, &mut f);
    assert!(f.contains(FindingKind::CascadeTagMissing { level: 1 }));
    assert!(!f.contains(FindingKind::BccMismatch { level: 1 }));
    assert_eq!(summary.uid, None);

    let four = [CascadeLevel::new([0x88, 0x00, 0x00, 0x00], 0x88); 4];
    obs.cascade_levels = &four;
    assert!(run(&obs).contains(FindingKind::CascadeLevelCountInvalid { count: 4 }));
}

#[test]
fn sak_cascade_bit_in_final_sak() {
    let mut obs = TypeAObservation::new();
    obs.sak = Some(Sak::from_byte(0x04));
    let f = run(&obs);
    assert!(f.contains(FindingKind::SakCascadeBitInFinalSak));
    assert!(!f.iter().any(|k| matches!(k, FindingKind::LegacyProprietaryCrypto { .. })));
}

#[test]
fn ats_without_layer4_sak_and_malformed_ats() {
    let ats = [0x05, 0x78];
    let mut obs = TypeAObservation::new();
    obs.sak = Some(Sak::from_byte(0x08));
    obs.ats = Some(&ats[..]);
    let f = run(&obs);
    assert!(f.contains(FindingKind::AtsWithoutPart4Sak));
    assert!(f.contains(FindingKind::AtsMalformed {
        error: Error::AtsTruncated {
            declared: 5,
            available: 2
        }
    }));
}

#[test]
fn ats_rfu_values() {
    // TL=5; T0=0xFD: b8 RFU set, TC1|TB1|TA1 present, FSCI 13 (RFU);
    // TA1=0x08 (b4 RFU); TB1=0xFF (FWI 15, SFGI 15); TC1=0x80 (RFU bit).
    let ats = [0x05, 0xFD, 0x08, 0xFF, 0x80, 0xAA, 0xBB];
    let mut obs = TypeAObservation::new();
    obs.sak = Some(Sak::from_byte(0x20));
    obs.ats = Some(&ats[..]);
    let f = run(&obs);
    for kind in [
        FindingKind::AtsT0RfuBitSet,
        FindingKind::AtsFsciRfu,
        FindingKind::AtsTa1RfuBitSet,
        FindingKind::AtsFwiRfu,
        FindingKind::AtsSfgiRfu,
        FindingKind::AtsTc1RfuBitsSet,
        FindingKind::AtsTrailingBytes { count: 2 },
    ] {
        assert!(f.contains(kind), "missing {kind}");
    }
    assert!(!f.contains(FindingKind::AtsWithoutPart4Sak));
}

#[test]
fn layer4_card_clean() {
    // TL=6; T0=0x75: TC1|TB1|TA1, FSCI 5 (64 bytes); TA1=0x77; TB1=0x81 (FWI 8, SFGI 1);
    // TC1=0x02; one historical byte 0x80.
    let ats = [0x06, 0x75, 0x77, 0x81, 0x02, 0x80];
    let mut obs = TypeAObservation::new();
    obs.atqa = Some(Atqa::from_wire([0x44, 0x03])); // 0x0344, double size
    obs.sak = Some(Sak::from_byte(0x20));
    obs.uid = Some(Uid::new(&UID7).unwrap());
    obs.ats = Some(&ats[..]);
    let mut f: Findings<8> = Findings::new();
    let summary = assess(&obs, &mut f);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f.contains(FindingKind::FamilyIdentified {
        hint: FamilyHint::Iso14443Part4
    }));
    assert_eq!(summary.iso14443_4, Some(true));

    let parsed = parse_ats(&ats).unwrap();
    assert_eq!(parsed.fsc(), Some(64));
    assert_eq!(parsed.ta1().max_pcd_to_picc_kbps(), 848);
    assert_eq!(parsed.tb1().fwi(), 8);
    assert_eq!(parsed.historical_bytes(), &[0x80]);
}

#[test]
fn extended_fsci_is_informational() {
    // TL=2, T0=0x09: FSCI 9 (512 bytes), no interface bytes.
    let ats = [0x02, 0x09];
    let mut obs = TypeAObservation::new();
    obs.ats = Some(&ats[..]);
    let f = run(&obs);
    assert!(f.contains(FindingKind::AtsFsciExtended));
    assert_eq!(f.max_severity(), Some(Severity::Info));
}

#[test]
fn atqa_coding_errors() {
    let mut obs = TypeAObservation::new();
    obs.atqa = Some(Atqa::from_u16(0x00C0)); // UID size 11 (RFU), no anti-collision bit
    let f = run(&obs);
    assert!(f.contains(FindingKind::AtqaUidSizeRfu));
    assert!(f.contains(FindingKind::AtqaAnticollisionBitsInvalid { bits: 0 }));
    assert!(!f.contains(FindingKind::AtqaRfuBitsSet));

    obs.atqa = Some(Atqa::from_u16(0x1024)); // b13 and b6 RFU set
    assert!(run(&obs).contains(FindingKind::AtqaRfuBitsSet));
}

#[test]
fn single_uid_starting_with_cascade_tag() {
    let mut obs = TypeAObservation::new();
    obs.uid = Some(Uid::new(&[0x88, 0x01, 0x02, 0x03]).unwrap());
    let f = run(&obs);
    assert!(f.contains(FindingKind::UidRfuPrefix));
    assert!(f.contains(FindingKind::CascadeTagInFinalLevel));
}

#[test]
fn findings_do_not_leak_uid_bytes() {
    let mut obs = TypeAObservation::new();
    obs.uid = Some(Uid::new(&UID7).unwrap());
    obs.atqa = Some(Atqa::from_u16(0x0004));
    let f = run(&obs);
    let text = format!("{f:?} {obs:?}");
    for needle in ["A1", "B2", "C3", "161", "178", "195"] {
        assert!(!text.contains(needle), "leaked {needle}: {text}");
    }
}
