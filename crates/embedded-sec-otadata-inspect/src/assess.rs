//! Assessment of an OTA data partition: posture, boot prediction and findings.

use crate::boot::{
    predict_boot, slot_for_sequence, BootContext, BootPrediction, BootTarget, DefaultApp,
    RollbackConfig, MAX_OTA_SLOTS,
};
use crate::entry::{EntryCondition, SelectEntry};
use crate::error::Error;
use crate::finding::{Finding, FindingList, SEQUENCE_NEAR_MAX};
use crate::layout::{AppLayout, AppPartition};
use crate::otadata::{parse_otadata, EntryIndex, OtaData};
use crate::state::OtaImageState;

/// Overall state of the two entries as stored (before any bootloader rewrite).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Posture {
    /// Both entries are erased.
    Erased,
    /// This entry is active.
    Active(EntryIndex),
    /// At least one entry is CRC-valid, but every such entry is `INVALID` or `ABORTED`.
    NoValidEntry,
    /// Data is present, but no entry holds a CRC-valid sequence. Nothing can be concluded
    /// about the update state; a raw dump of a flash-encrypted device looks like this.
    Unverifiable,
}

/// Result of an assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report {
    /// Overall state of the entries.
    pub posture: Posture,
    /// The bootloader's expected first choice.
    pub prediction: BootPrediction,
    /// Findings.
    pub findings: FindingList,
}

/// Assesses decoded OTA data with what the caller knows about the device.
#[must_use]
pub fn assess(data: &OtaData, ctx: &BootContext) -> Report {
    run(data, ctx, None)
}

/// Like [`assess`], with the OTA app count and factory presence taken from `layout`, plus
/// checks of the layout itself.
#[must_use]
pub fn assess_with_layout(
    data: &OtaData,
    layout: &AppLayout<'_>,
    rollback: RollbackConfig,
) -> Report {
    run(data, &layout.boot_context(rollback), Some(layout))
}

/// Decodes an OTA data partition image and assesses it.
///
/// # Errors
///
/// [`Error::Truncated`] if `bytes` is shorter than [`crate::OTADATA_MIN_LEN`].
pub fn inspect(bytes: &[u8], ctx: &BootContext) -> Result<Report, Error> {
    parse_otadata(bytes).map(|data| assess(&data, ctx))
}

fn run(data: &OtaData, ctx: &BootContext, layout: Option<&AppLayout<'_>>) -> Report {
    let posture = posture_of(data);
    let prediction = predict_boot(data, ctx);
    let mut findings = FindingList::new();

    match posture {
        Posture::Erased => findings.push(Finding::OtadataErased),
        Posture::Active(_) => {}
        Posture::NoValidEntry => findings.push(Finding::NoValidEntry),
        Posture::Unverifiable => {
            findings.push(Finding::NoValidEntry);
            findings.push(Finding::NoEntryVerifies);
        }
    }
    let active = data.active_entry();
    for (index, entry) in data.entries() {
        check_entry(index, entry, active == Some(index), ctx, layout, &mut findings);
        if data.tail_is_erased(index) == Some(false) {
            findings.push(Finding::SectorTailNotErased { entry: index });
        }
    }
    check_selection(data, ctx, layout, &prediction, &mut findings);
    if let Some(layout) = layout {
        check_layout(layout, &mut findings);
    }
    if ctx.ota_app_count() == Some(0) && data.newest_verified_entry().is_some() {
        findings.push(Finding::OtadataWithoutOtaApps);
    }

    Report {
        posture,
        prediction,
        findings,
    }
}

fn posture_of(data: &OtaData) -> Posture {
    if data.entries().iter().all(|(_, entry)| entry.is_erased()) {
        Posture::Erased
    } else if let Some(index) = data.active_entry() {
        Posture::Active(index)
    } else if data.newest_verified_entry().is_some() {
        Posture::NoValidEntry
    } else {
        Posture::Unverifiable
    }
}

/// Checks that need one entry only.
fn check_entry(
    index: EntryIndex,
    entry: &SelectEntry,
    active: bool,
    ctx: &BootContext,
    layout: Option<&AppLayout<'_>>,
    findings: &mut FindingList,
) {
    match entry.condition() {
        EntryCondition::Erased => return,
        EntryCondition::SequenceErased => {
            findings.push(Finding::SequenceErasedNotBlank { entry: index });
            return;
        }
        EntryCondition::CrcMismatch => {
            findings.push(Finding::EntryCrcMismatch {
                entry: index,
                sequence: entry.sequence(),
                stored: entry.stored_crc(),
                computed: entry.computed_crc(),
            });
            return;
        }
        EntryCondition::Rejected | EntryCondition::Valid => {}
    }

    // From here on the sequence is CRC-valid, so the other fields are worth interpreting.
    let sequence = entry.sequence();
    if sequence == 0 {
        findings.push(Finding::SequenceZeroWraps { entry: index });
    } else if sequence >= SEQUENCE_NEAR_MAX {
        findings.push(Finding::SequenceNearMax {
            entry: index,
            sequence,
        });
    }

    let state = entry.state();
    match state {
        OtaImageState::PendingVerify => findings.push(Finding::PendingVerifyLeft {
            entry: index,
            active,
        }),
        OtaImageState::Unknown(raw) => {
            findings.push(Finding::UnknownOtaState { entry: index, raw });
        }
        _ => {}
    }
    if ctx.rollback() == RollbackConfig::Disabled && state.is_rollback_tracking() {
        findings.push(Finding::RollbackStateWithoutRollback {
            entry: index,
            state,
        });
    }

    if entry.is_valid() {
        if let Some(slot) = slot_of(entry, ctx) {
            let missing = layout.is_some_and(|l| l.partition_for_slot(slot).is_none());
            if slot >= MAX_OTA_SLOTS || missing {
                findings.push(Finding::SlotWithoutPartition { entry: index, slot });
            }
        }
    }
    if !entry.label_is_erased() {
        findings.push(Finding::SeqLabelNonDefault { entry: index });
    }
}

/// Checks that need both entries or the boot prediction.
fn check_selection(
    data: &OtaData,
    ctx: &BootContext,
    layout: Option<&AppLayout<'_>>,
    prediction: &BootPrediction,
    findings: &mut FindingList,
) {
    let first = data.entry(EntryIndex::First);
    let second = data.entry(EntryIndex::Second);
    if first.is_valid() && second.is_valid() {
        if first.sequence() == second.sequence() {
            findings.push(Finding::DuplicateSequence {
                sequence: first.sequence(),
            });
        } else if let (Some(a), Some(b)) = (slot_of(first, ctx), slot_of(second, ctx)) {
            if a == b {
                findings.push(Finding::RollbackSameSlot { slot: a });
            }
        }
    }

    if let Some(index) = data.newest_verified_entry() {
        let state = data.entry(index).state();
        if state.is_rejected() {
            findings.push(Finding::LatestEntryRejected {
                entry: index,
                state,
            });
        }
    }

    if let Some(index) = data.active_entry() {
        match data.entry(index).state() {
            OtaImageState::New => findings.push(Finding::ActiveNewUnbooted { entry: index }),
            OtaImageState::Undefined if ctx.rollback() == RollbackConfig::Enabled => {
                findings.push(Finding::ActiveUnmonitored { entry: index });
            }
            _ => {}
        }
    }

    if let Some(default_slot) = default_ota_slot(prediction, layout) {
        let rejected = data.entries().into_iter().find(|&(index, entry)| {
            entry.is_verified()
                && (entry.state().is_rejected() || prediction.is_marked_aborted(index))
                && slot_of(entry, ctx) == Some(default_slot)
        });
        if let Some((entry, _)) = rejected {
            findings.push(Finding::FallbackBootsRejectedSlot {
                entry,
                slot: default_slot,
            });
        }
    }
}

/// The OTA slot booted by default: `ota_0`, or the lowest slot present in `layout`. `None`
/// when the prediction is not "first OTA app".
fn default_ota_slot(prediction: &BootPrediction, layout: Option<&AppLayout<'_>>) -> Option<u8> {
    match (prediction.target, layout) {
        (
            BootTarget::Default {
                app: DefaultApp::FirstOta,
                ..
            },
            Some(layout),
        ) => layout
            .partition_for_target(&prediction.target)
            .and_then(AppPartition::ota_slot),
        (
            BootTarget::Default {
                app: DefaultApp::FirstOta,
                ..
            },
            None,
        ) => Some(0),
        _ => None,
    }
}

fn check_layout(layout: &AppLayout<'_>, findings: &mut FindingList) {
    let bootloader = layout.ota_app_count();
    let app_api = layout.contiguous_ota_count();
    if bootloader != app_api {
        findings.push(Finding::OtaCountMismatch {
            bootloader,
            app_api,
        });
    }
    let slots = layout.duplicate_slots();
    if slots != 0 {
        findings.push(Finding::DuplicateOtaSubtype { slots });
    }
}

/// The slot an entry's sequence maps to, if the OTA app count is known and not 0.
fn slot_of(entry: &SelectEntry, ctx: &BootContext) -> Option<u8> {
    ctx.ota_app_count()
        .and_then(|count| slot_for_sequence(entry.sequence(), count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::ENTRY_SIZE;

    const ERASED: SelectEntry = SelectEntry::from_bytes(&[0xFF; ENTRY_SIZE]);

    #[test]
    fn erased_posture_and_finding() {
        let data = OtaData::from_entries(ERASED, ERASED);
        let report = assess(&data, &BootContext::new());
        assert_eq!(report.posture, Posture::Erased);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(
            report.findings.iter().next(),
            Some(&Finding::OtadataErased)
        );
    }

    #[test]
    fn inspect_propagates_truncation() {
        assert_eq!(
            inspect(&[0xFF; 32], &BootContext::new()),
            Err(Error::Truncated {
                needed: 0x2000,
                actual: 32
            })
        );
    }

    #[test]
    fn all_zero_entry_is_a_crc_mismatch() {
        // Sequence 0 needs CRC 0xFFFFFFFF; an all-zero entry stores 0.
        let zero = SelectEntry::from_bytes(&[0; ENTRY_SIZE]);
        let report = assess(&OtaData::from_entries(zero, ERASED), &BootContext::new());
        assert_eq!(report.posture, Posture::Unverifiable);
        assert!(report.findings.iter().any(|f| *f
            == Finding::EntryCrcMismatch {
                entry: EntryIndex::First,
                sequence: 0,
                stored: 0,
                computed: 0xFFFF_FFFF,
            }));
    }
}
