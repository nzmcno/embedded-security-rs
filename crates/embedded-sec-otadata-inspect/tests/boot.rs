//! Boot prediction: hand-traced through `bootloader_utility_get_selected_boot_partition`.

mod common;

use common::*;
use embedded_sec_otadata_inspect::{
    predict_boot, BootContext, BootTarget, DefaultApp, DefaultReason, EntryIndex, RollbackConfig,
};

const NO_FACTORY: BootContext = BootContext::new()
    .with_ota_app_count(2)
    .with_factory(false)
    .with_rollback(RollbackConfig::Disabled);

const WITH_FACTORY: BootContext = NO_FACTORY.with_factory(true);

fn ota(entry: EntryIndex, sequence: u32, slot: u8) -> BootTarget {
    BootTarget::Ota {
        entry,
        sequence,
        slot: Some(slot),
    }
}

fn default(reason: DefaultReason, app: DefaultApp) -> BootTarget {
    BootTarget::Default { reason, app }
}

#[test]
fn erased_uses_factory_or_ota_0() {
    let d = data(ERASED, ERASED);
    let p = predict_boot(&d, &WITH_FACTORY);
    assert_eq!(
        p.target,
        default(DefaultReason::NoSelectableEntry, DefaultApp::Factory)
    );
    assert_eq!(p.target.ota_slot(), None);
    assert!(!p.initial_rewrite);

    let p = predict_boot(&d, &NO_FACTORY);
    assert_eq!(
        p.target,
        default(DefaultReason::NoSelectableEntry, DefaultApp::FirstOta)
    );
    assert_eq!(p.target.ota_slot(), Some(0));
    assert!(p.initial_rewrite);

    let p = predict_boot(&d, &BootContext::new());
    assert_eq!(
        p.target,
        default(DefaultReason::NoSelectableEntry, DefaultApp::Unknown)
    );
    assert!(!p.initial_rewrite);
}

#[test]
fn higher_sequence_selects_its_slot() {
    let d = data(raw_entry(3, 2), raw_entry(2, 2));
    // (3 - 1) % 2 = 0
    assert_eq!(
        predict_boot(&d, &WITH_FACTORY).target,
        ota(EntryIndex::First, 3, 0)
    );
    // (3 - 1) % 3 = 2
    assert_eq!(
        predict_boot(&d, &WITH_FACTORY.with_ota_app_count(3)).target,
        ota(EntryIndex::First, 3, 2)
    );
    // Unknown count: the entry is known, the slot is not.
    assert_eq!(
        predict_boot(&d, &BootContext::new()).target,
        BootTarget::Ota {
            entry: EntryIndex::First,
            sequence: 3,
            slot: None,
        }
    );
}

#[test]
fn corrupt_entries() {
    // One corrupt entry: the other one is used although its sequence is lower.
    let d = data(SEQ1_VALID, raw_bad_crc(2, 2));
    assert_eq!(
        predict_boot(&d, &WITH_FACTORY).target,
        ota(EntryIndex::First, 1, 0)
    );
    // Both corrupt: not "both invalid" (the CRC is not part of that check), so the default is
    // reached through the "no active entry" branch, which does not repair entry 0.
    let d = data(raw_bad_crc(1, 2), raw_bad_crc(2, 2));
    let p = predict_boot(&d, &NO_FACTORY);
    assert_eq!(
        p.target,
        default(DefaultReason::CrcMismatch, DefaultApp::FirstOta)
    );
    assert!(!p.initial_rewrite);
    // One erased, one corrupt: same branch.
    let d = data(ERASED, raw_bad_crc(2, 2));
    assert_eq!(
        predict_boot(&d, &WITH_FACTORY).target,
        default(DefaultReason::CrcMismatch, DefaultApp::Factory)
    );
}

#[test]
fn initial_rewrite_needs_no_verified_sequence() {
    // Both entries rejected, CRCs intact: ota_0 is tried, entry 0 stays.
    let d = data(raw_entry(1, 4), raw_entry(2, 3));
    let p = predict_boot(&d, &NO_FACTORY);
    assert_eq!(
        p.target,
        default(DefaultReason::NoSelectableEntry, DefaultApp::FirstOta)
    );
    assert!(!p.initial_rewrite);
    // Rejected states with broken CRCs count as initial contents.
    let d = data(raw_bad_crc(1, 4), raw_bad_crc(2, 3));
    assert!(predict_boot(&d, &NO_FACTORY).initial_rewrite);
}

#[test]
fn no_ota_apps() {
    let d = data(SEQ1_VALID, ERASED);
    assert_eq!(
        predict_boot(&d, &WITH_FACTORY.with_ota_app_count(0)).target,
        default(DefaultReason::NoOtaApps, DefaultApp::Factory)
    );
    let p = predict_boot(&d, &NO_FACTORY.with_ota_app_count(0));
    assert_eq!(
        p.target,
        default(DefaultReason::NoOtaApps, DefaultApp::NoneBootable)
    );
    assert_eq!(p.target.ota_slot(), None);
    assert!(!p.initial_rewrite);
}

#[test]
fn pending_verify_rolls_back_when_enabled() {
    let d = data(SEQ1_VALID, SEQ2_PENDING);
    let enabled = predict_boot(&d, &WITH_FACTORY.with_rollback(RollbackConfig::Enabled));
    assert_eq!(enabled.target, ota(EntryIndex::First, 1, 0));
    assert_eq!(enabled.pending_marked_aborted, [false, true]);
    assert!(!enabled.is_marked_aborted(EntryIndex::First));
    assert!(enabled.is_marked_aborted(EntryIndex::Second));
    assert!(!enabled.depends_on_rollback);

    let disabled = predict_boot(&d, &WITH_FACTORY);
    assert_eq!(disabled.target, ota(EntryIndex::Second, 2, 1));
    assert_eq!(disabled.pending_marked_aborted, [false, false]);
    assert!(!disabled.depends_on_rollback);

    let unknown = predict_boot(&d, &WITH_FACTORY.with_rollback(RollbackConfig::Unknown));
    assert_eq!(unknown.target, disabled.target);
    assert!(unknown.depends_on_rollback);
}

#[test]
fn only_entry_pending_falls_back_to_default() {
    let d = data(raw_entry(1, 1), ERASED);
    let p = predict_boot(&d, &NO_FACTORY.with_rollback(RollbackConfig::Enabled));
    assert_eq!(
        p.target,
        default(DefaultReason::NoSelectableEntry, DefaultApp::FirstOta)
    );
    assert_eq!(p.pending_marked_aborted, [true, false]);
    assert!(!p.initial_rewrite); // entry 0 still holds a CRC-valid sequence
}

#[test]
fn new_becomes_pending_only_when_enabled_and_selected() {
    let enabled = WITH_FACTORY.with_rollback(RollbackConfig::Enabled);
    let d = data(SEQ1_VALID, raw_entry(2, 0));
    let p = predict_boot(&d, &enabled);
    assert_eq!(p.target, ota(EntryIndex::Second, 2, 1));
    assert!(p.new_marked_pending);
    assert!(!predict_boot(&d, &WITH_FACTORY).new_marked_pending);
    // NEW on the older entry is not touched.
    let d = data(raw_entry(1, 0), raw_entry(2, 2));
    assert!(!predict_boot(&d, &enabled).new_marked_pending);
}

#[test]
fn unknown_state_is_selected() {
    let d = data(SEQ1_VALID, raw_entry(2, 0x0000_0007));
    assert_eq!(
        predict_boot(&d, &WITH_FACTORY).target,
        ota(EntryIndex::Second, 2, 1)
    );
}
