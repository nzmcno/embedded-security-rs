//! Exact finding lists for representative partitions. All fixtures are synthetic.

mod common;

use common::*;
use embedded_sec_otadata_inspect::{
    assess, assess_with_layout, inspect, AppLayout, AppPartition, BootContext, BootTarget,
    DefaultApp, DefaultReason, EntryIndex, Finding, OtaImageState, Posture, RollbackConfig,
    Severity,
};

const TWO_APPS: BootContext = BootContext::new().with_ota_app_count(2).with_factory(true);
const NO_FACTORY: BootContext = TWO_APPS.with_factory(false);
const ENABLED: BootContext = TWO_APPS.with_rollback(RollbackConfig::Enabled);
const DISABLED: BootContext = TWO_APPS.with_rollback(RollbackConfig::Disabled);

#[test]
fn healthy_partition_has_no_findings() {
    let report = inspect(&image(raw_entry(1, 2), raw_entry(2, 2)), &ENABLED).unwrap();
    assert_eq!(report.posture, Posture::Active(EntryIndex::Second));
    assert!(report.findings.is_empty());
    assert_eq!(report.findings.max_severity(), None);
    assert_eq!(report.prediction.target.ota_slot(), Some(1));
}

#[test]
fn erased_partition() {
    let report = inspect(&image(ERASED, ERASED), &NO_FACTORY).unwrap();
    assert_eq!(report.posture, Posture::Erased);
    assert_eq!(codes(&report), ["OTADATA_ERASED"]);
    assert_eq!(report.prediction.target.ota_slot(), Some(0));
}

#[test]
fn single_corrupt_entry() {
    let report = assess(&data(SEQ1_VALID, raw_bad_crc(2, 2)), &TWO_APPS);
    assert_eq!(report.posture, Posture::Active(EntryIndex::First));
    // CRC(2) = 0x55F63774; the fixture flips bit 0 of the low byte.
    let findings: Vec<Finding> = report.findings.iter().copied().collect();
    assert_eq!(
        findings,
        [Finding::EntryCrcMismatch {
            entry: EntryIndex::Second,
            sequence: 2,
            stored: 0x55F6_3775,
            computed: 0x55F6_3774,
        }]
    );
}

#[test]
fn both_corrupt() {
    let report = assess(&data(raw_bad_crc(1, 2), raw_bad_crc(2, 2)), &TWO_APPS);
    assert_eq!(report.posture, Posture::Unverifiable);
    assert_eq!(
        codes(&report),
        [
            "NO_VALID_ENTRY",
            "NO_ENTRY_VERIFIES",
            "ENTRY_CRC_MISMATCH",
            "ENTRY_CRC_MISMATCH"
        ]
    );
    assert_eq!(report.findings.max_severity(), Some(Severity::Medium));
}

#[test]
fn erased_sequence_with_other_bytes_written() {
    // The CRC matches 0xFFFFFFFF, but the marker still disables the entry.
    let report = assess(&data(raw_entry(u32::MAX, 2), ERASED), &TWO_APPS);
    assert_eq!(report.posture, Posture::Unverifiable);
    assert_eq!(
        codes(&report),
        [
            "NO_VALID_ENTRY",
            "NO_ENTRY_VERIFIES",
            "SEQUENCE_ERASED_NOT_BLANK"
        ]
    );
}

#[test]
fn sequence_zero() {
    let report = assess(&data(SEQ0_REST_ERASED, ERASED), &TWO_APPS);
    assert_eq!(report.posture, Posture::Active(EntryIndex::First));
    assert_eq!(codes(&report), ["SEQUENCE_ZERO_WRAPS"]);
    // 0xFFFFFFFF % 2 = 1
    assert_eq!(report.prediction.target.ota_slot(), Some(1));
}

#[test]
fn sequence_one_is_unremarkable() {
    let report = assess(&data(SEQ1_VALID, ERASED), &TWO_APPS);
    assert!(report.findings.is_empty());
}

#[test]
fn sequence_near_max_threshold() {
    for (sequence, expected) in [
        (0xFFFF_FFEF, false),
        (0xFFFF_FFF0, true),
        (0xFFFF_FFFE, true),
    ] {
        let report = assess(&data(raw_entry(sequence, 2), ERASED), &TWO_APPS);
        assert_eq!(
            codes(&report).contains(&"SEQUENCE_NEAR_U32_MAX"),
            expected,
            "sequence {sequence:#x}"
        );
        assert_eq!(report.findings.len(), usize::from(expected));
    }
}

#[test]
fn duplicate_sequence() {
    let report = assess(&data(raw_entry(4, 2), raw_entry(4, 2)), &TWO_APPS);
    assert_eq!(report.posture, Posture::Active(EntryIndex::First));
    assert_eq!(codes(&report), ["DUPLICATE_SEQUENCE"]);
}

#[test]
fn entries_sharing_a_slot() {
    // (1 - 1) % 2 = 0 and (3 - 1) % 2 = 0
    let report = assess(&data(SEQ1_VALID, raw_entry(3, 2)), &TWO_APPS);
    let findings: Vec<Finding> = report.findings.iter().copied().collect();
    assert_eq!(findings, [Finding::RollbackSameSlot { slot: 0 }]);
    // Without the OTA app count the slots are unknown.
    let report = assess(&data(SEQ1_VALID, raw_entry(3, 2)), &BootContext::new());
    assert!(report.findings.is_empty());
}

#[test]
fn unknown_state() {
    let report = assess(&data(SEQ1_VALID, raw_entry(2, 7)), &TWO_APPS);
    let findings: Vec<Finding> = report.findings.iter().copied().collect();
    assert_eq!(
        findings,
        [Finding::UnknownOtaState {
            entry: EntryIndex::Second,
            raw: 7
        }]
    );
}

#[test]
fn pending_verify_left_on_the_active_entry() {
    let d = data(SEQ1_VALID, SEQ2_PENDING);
    let report = assess(&d, &ENABLED);
    assert_eq!(report.posture, Posture::Active(EntryIndex::Second));
    assert_eq!(codes(&report), ["PENDING_VERIFY_LEFT"]);
    assert_eq!(report.findings.max_severity(), Some(Severity::Medium));
    assert_eq!(report.prediction.target.ota_slot(), Some(0)); // rolled back

    let report = assess(&d, &DISABLED);
    assert_eq!(
        codes(&report),
        ["PENDING_VERIFY_LEFT", "ROLLBACK_STATE_WITHOUT_ROLLBACK"]
    );
    assert_eq!(report.prediction.target.ota_slot(), Some(1));
}

#[test]
fn pending_verify_left_on_the_older_entry() {
    let report = assess(&data(raw_entry(1, 1), raw_entry(2, 2)), &ENABLED);
    assert_eq!(codes(&report), ["PENDING_VERIFY_LEFT"]);
    assert_eq!(report.findings.max_severity(), Some(Severity::Low));
}

#[test]
fn active_new() {
    let d = data(SEQ1_VALID, raw_entry(2, 0));
    assert_eq!(codes(&assess(&d, &ENABLED)), ["ACTIVE_NEW_UNBOOTED"]);
    assert_eq!(
        codes(&assess(&d, &DISABLED)),
        ["ROLLBACK_STATE_WITHOUT_ROLLBACK", "ACTIVE_NEW_UNBOOTED"]
    );
}

#[test]
fn active_undefined() {
    let d = data(SEQ1_VALID, raw_undefined(2));
    assert_eq!(codes(&assess(&d, &ENABLED)), ["ACTIVE_UNMONITORED"]);
    assert!(assess(&d, &DISABLED).findings.is_empty());
    assert!(assess(&d, &TWO_APPS).findings.is_empty()); // rollback unknown
}

#[test]
fn newest_entry_rejected() {
    for (raw, state) in [(3, OtaImageState::Invalid), (4, OtaImageState::Aborted)] {
        let report = assess(&data(SEQ1_VALID, raw_entry(2, raw)), &ENABLED);
        assert_eq!(report.posture, Posture::Active(EntryIndex::First));
        let findings: Vec<Finding> = report.findings.iter().copied().collect();
        assert_eq!(
            findings,
            [Finding::LatestEntryRejected {
                entry: EntryIndex::Second,
                state,
            }]
        );
        assert_eq!(report.prediction.target.ota_slot(), Some(0));
    }
}

#[test]
fn older_rejected_entry_is_not_reported() {
    let report = assess(&data(raw_entry(1, 4), raw_entry(2, 2)), &ENABLED);
    assert!(report.findings.is_empty());
}

#[test]
fn both_rejected_without_factory() {
    // Entry 0 rejected slot (1 - 1) % 2 = 0, which is exactly the default.
    let d = data(raw_entry(1, 4), raw_entry(2, 3));
    let report = assess(&d, &NO_FACTORY);
    assert_eq!(report.posture, Posture::NoValidEntry);
    assert_eq!(
        codes(&report),
        [
            "NO_VALID_ENTRY",
            "LATEST_ENTRY_REJECTED",
            "FALLBACK_BOOTS_REJECTED_SLOT"
        ]
    );
    // With a factory app the default is not a rejected slot.
    assert_eq!(
        codes(&assess(&d, &TWO_APPS)),
        ["NO_VALID_ENTRY", "LATEST_ENTRY_REJECTED"]
    );
}

#[test]
fn aborting_the_only_entry_falls_back_to_the_same_slot() {
    let ctx = NO_FACTORY.with_rollback(RollbackConfig::Enabled);
    let report = assess(&data(raw_entry(1, 1), ERASED), &ctx);
    assert_eq!(
        codes(&report),
        ["PENDING_VERIFY_LEFT", "FALLBACK_BOOTS_REJECTED_SLOT"]
    );
    assert_eq!(
        report.prediction.target,
        BootTarget::Default {
            reason: DefaultReason::NoSelectableEntry,
            app: DefaultApp::FirstOta,
        }
    );
}

#[test]
fn rejected_plus_corrupt() {
    let report = assess(&data(raw_entry(1, 4), raw_bad_crc(2, 2)), &TWO_APPS);
    assert_eq!(report.posture, Posture::NoValidEntry);
    assert_eq!(
        codes(&report),
        [
            "NO_VALID_ENTRY",
            "ENTRY_CRC_MISMATCH",
            "LATEST_ENTRY_REJECTED"
        ]
    );
    assert_eq!(
        report.prediction.target,
        BootTarget::Default {
            reason: DefaultReason::CrcMismatch,
            app: DefaultApp::Factory,
        }
    );
}

#[test]
fn label_content() {
    let mut labelled = SEQ1_VALID;
    labelled[4] = b'x'; // first seq_label byte
    let report = assess(&data(labelled, ERASED), &TWO_APPS);
    assert_eq!(codes(&report), ["SEQ_LABEL_NON_DEFAULT"]);
    assert_eq!(report.findings.max_severity(), Some(Severity::Info));
}

#[test]
fn sector_tail_content() {
    let mut bytes = image(SEQ1_VALID, ERASED);
    bytes[0x1FFF] = 0x00; // last byte of sector 1, whose entry is erased
    let report = inspect(&bytes, &TWO_APPS).unwrap();
    let findings: Vec<Finding> = report.findings.iter().copied().collect();
    assert_eq!(
        findings,
        [Finding::SectorTailNotErased {
            entry: EntryIndex::Second
        }]
    );
}

#[test]
fn no_ota_apps() {
    let ctx = TWO_APPS.with_ota_app_count(0);
    let report = assess(&data(SEQ1_VALID, ERASED), &ctx);
    assert_eq!(codes(&report), ["OTADATA_WITHOUT_OTA_APPS"]);
    assert_eq!(
        codes(&assess(&data(ERASED, ERASED), &ctx)),
        ["OTADATA_ERASED"]
    );
}

#[test]
fn slot_out_of_range() {
    // A count above 16 needs duplicated subtypes: (17 - 1) % 20 = 16, but slots end at 15.
    let ctx = TWO_APPS.with_ota_app_count(20);
    let report = assess(&data(raw_entry(17, 2), ERASED), &ctx);
    let findings: Vec<Finding> = report.findings.iter().copied().collect();
    assert_eq!(
        findings,
        [Finding::SlotWithoutPartition {
            entry: EntryIndex::First,
            slot: 16
        }]
    );
    let report = assess(&data(raw_entry(16, 2), ERASED), &ctx);
    assert!(report.findings.is_empty()); // slot 15
}

#[test]
fn consistent_layout() {
    let parts = [
        AppPartition::new("factory", 0x00),
        AppPartition::new("ota_0", 0x10),
        AppPartition::new("ota_1", 0x11),
    ];
    let layout = AppLayout::from_partitions(&parts);
    let report = assess_with_layout(
        &data(SEQ1_VALID, raw_entry(2, 2)),
        &layout,
        RollbackConfig::Enabled,
    );
    assert!(report.findings.is_empty());
    let target = layout.partition_for_target(&report.prediction.target);
    assert_eq!(target.map(|p| p.label), Some("ota_1"));
}

#[test]
fn layout_with_a_gap() {
    // Two OTA apps, so sequence 2 selects slot 1, which does not exist.
    let parts = [
        AppPartition::new("ota_0", 0x10),
        AppPartition::new("ota_2", 0x12),
    ];
    let layout = AppLayout::from_partitions(&parts);
    let report = assess_with_layout(
        &data(SEQ1_VALID, raw_entry(2, 2)),
        &layout,
        RollbackConfig::Unknown,
    );
    let findings: Vec<Finding> = report.findings.iter().copied().collect();
    assert_eq!(
        findings,
        [
            Finding::SlotWithoutPartition {
                entry: EntryIndex::Second,
                slot: 1
            },
            Finding::OtaCountMismatch {
                bootloader: 2,
                app_api: 1
            },
        ]
    );
}

#[test]
fn default_slot_is_the_lowest_one_present() {
    // Both entries are rejected. ota_0 does not exist, so the scan reaches ota_1 first, the
    // slot of sequence 2: (2 - 1) % 2 = 1.
    let parts = [
        AppPartition::new("ota_1", 0x11),
        AppPartition::new("ota_2", 0x12),
    ];
    let layout = AppLayout::from_partitions(&parts);
    let report = assess_with_layout(
        &data(raw_entry(1, 4), raw_entry(2, 3)),
        &layout,
        RollbackConfig::Unknown,
    );
    assert_eq!(
        codes(&report),
        [
            "NO_VALID_ENTRY",
            "LATEST_ENTRY_REJECTED",
            "FALLBACK_BOOTS_REJECTED_SLOT",
            "OTA_COUNT_MISMATCH"
        ]
    );
    assert!(report.findings.iter().any(|f| *f
        == Finding::FallbackBootsRejectedSlot {
            entry: EntryIndex::Second,
            slot: 1,
        }));
    let target = layout.partition_for_target(&report.prediction.target);
    assert_eq!(target.map(|p| p.label), Some("ota_1"));
}

#[test]
fn layout_with_a_duplicate() {
    // Three OTA app partitions, but only slots 0 and 1 exist.
    let parts = [
        AppPartition::new("a", 0x10),
        AppPartition::new("b", 0x10),
        AppPartition::new("c", 0x11),
    ];
    let layout = AppLayout::from_partitions(&parts);
    let report = assess_with_layout(
        &data(SEQ1_VALID, raw_entry(2, 2)),
        &layout,
        RollbackConfig::Unknown,
    );
    let findings: Vec<Finding> = report.findings.iter().copied().collect();
    assert_eq!(
        findings,
        [
            Finding::OtaCountMismatch {
                bootloader: 3,
                app_api: 2
            },
            Finding::DuplicateOtaSubtype { slots: 0b01 },
        ]
    );
}
