//! Typed findings, severities and the bounded list that holds them.

use core::fmt;

use crate::otadata::EntryIndex;
use crate::state::OtaImageState;

/// First sequence number reported by [`Finding::SequenceNearMax`].
///
/// Switching to another of at most 16 slots raises the sequence by at most 15, so from
/// `0xFFFFFFF0` on the next update can reach the erased marker `0xFFFFFFFF` or wrap.
pub const SEQUENCE_NEAR_MAX: u32 = 0xFFFF_FFF0;

/// Capacity of [`FindingList`]. One assessment produces fewer findings than this.
pub const MAX_FINDINGS: usize = 24;

/// Ordered severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Severity {
    /// Informational; no action implied.
    Info,
    /// Unusual, but the bootloader copes with it.
    Low,
    /// The device is likely to boot something other than intended, or update state was lost.
    Medium,
}

/// An observation about an OTA data partition. [`Finding::code`] is stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding {
    /// Both entries are erased: initial state, the bootloader uses its default app.
    OtadataErased,
    /// Data is present, but the bootloader accepts neither entry.
    NoValidEntry,
    /// No entry holds a CRC-valid sequence: corruption, foreign data, or the raw dump of a
    /// flash-encrypted device.
    NoEntryVerifies,
    /// The stored CRC does not match the sequence; the bootloader ignores the entry.
    EntryCrcMismatch {
        /// The affected entry.
        entry: EntryIndex,
        /// Its sequence number.
        sequence: u32,
        /// CRC stored in the entry.
        stored: u32,
        /// CRC computed from the sequence number.
        computed: u32,
    },
    /// The sequence is the erased marker, but other bytes of the entry are written.
    SequenceErasedNotBlank {
        /// The affected entry.
        entry: EntryIndex,
    },
    /// CRC-valid entry with sequence 0: `0 - 1` wraps when the slot is computed. ESP-IDF
    /// numbers sequences from 1.
    SequenceZeroWraps {
        /// The affected entry.
        entry: EntryIndex,
    },
    /// CRC-valid sequence at or above [`SEQUENCE_NEAR_MAX`].
    SequenceNearMax {
        /// The affected entry.
        entry: EntryIndex,
        /// Its sequence number.
        sequence: u32,
    },
    /// Both entries are valid with the same sequence; entry 0 wins.
    DuplicateSequence {
        /// The shared sequence number.
        sequence: u32,
    },
    /// CRC-valid entry with a state ESP-IDF does not define; the bootloader accepts it.
    UnknownOtaState {
        /// The affected entry.
        entry: EntryIndex,
        /// The raw state value.
        raw: u32,
    },
    /// The image was started once and never confirmed. With rollback enabled the next boot
    /// marks it `ABORTED`.
    PendingVerifyLeft {
        /// The affected entry.
        entry: EntryIndex,
        /// Whether it is the active entry.
        active: bool,
    },
    /// The active entry is `NEW`: an update is selected but was not yet booted by a
    /// rollback-enabled bootloader.
    ActiveNewUnbooted {
        /// The active entry.
        entry: EntryIndex,
    },
    /// Rollback is enabled, but the active entry is `UNDEFINED`: this image boots without
    /// first-boot monitoring.
    ActiveUnmonitored {
        /// The active entry.
        entry: EntryIndex,
    },
    /// A state used only with rollback (`NEW` / `PENDING_VERIFY`) although the caller said
    /// that rollback is disabled.
    RollbackStateWithoutRollback {
        /// The affected entry.
        entry: EntryIndex,
        /// Its state.
        state: OtaImageState,
    },
    /// The entry that would be active by sequence number is `INVALID` or `ABORTED`:
    /// consistent with an update that was rolled back.
    LatestEntryRejected {
        /// The rejected entry.
        entry: EntryIndex,
        /// Its state.
        state: OtaImageState,
    },
    /// Both valid entries select the same slot, so there is no distinct image to roll back
    /// to through the OTA data.
    RollbackSameSlot {
        /// The shared slot.
        slot: u8,
    },
    /// Without a factory app the bootloader defaults to the first OTA app, which is in the
    /// slot a rejected entry points to.
    FallbackBootsRejectedSlot {
        /// The rejected entry.
        entry: EntryIndex,
        /// The default slot: 0, or the lowest slot of the supplied layout.
        slot: u8,
    },
    /// `seq_label` of a CRC-valid entry is not erased.
    SeqLabelNonDefault {
        /// The affected entry.
        entry: EntryIndex,
    },
    /// Bytes after the entry in its sector are not erased.
    SectorTailNotErased {
        /// The entry at the start of the sector.
        entry: EntryIndex,
    },
    /// A valid entry selects a slot that is out of range (16 or above) or missing from the
    /// supplied layout.
    SlotWithoutPartition {
        /// The affected entry.
        entry: EntryIndex,
        /// The computed slot.
        slot: u8,
    },
    /// The bootloader and the app API count a different number of OTA apps (gap or duplicate
    /// in the `ota_N` subtypes), so they can map one sequence to different slots.
    OtaCountMismatch {
        /// Count used by the bootloader.
        bootloader: u8,
        /// Count used by `esp_ota_get_app_partition_count`.
        app_api: u8,
    },
    /// Two or more app partitions share an `ota_N` subtype.
    DuplicateOtaSubtype {
        /// Bit n is set when `ota_n` is duplicated.
        slots: u16,
    },
    /// A CRC-valid entry exists, but there are no OTA app partitions.
    OtadataWithoutOtaApps,
}

impl Finding {
    /// Stable machine-readable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::OtadataErased => "OTADATA_ERASED",
            Self::NoValidEntry => "NO_VALID_ENTRY",
            Self::NoEntryVerifies => "NO_ENTRY_VERIFIES",
            Self::EntryCrcMismatch { .. } => "ENTRY_CRC_MISMATCH",
            Self::SequenceErasedNotBlank { .. } => "SEQUENCE_ERASED_NOT_BLANK",
            Self::SequenceZeroWraps { .. } => "SEQUENCE_ZERO_WRAPS",
            Self::SequenceNearMax { .. } => "SEQUENCE_NEAR_U32_MAX",
            Self::DuplicateSequence { .. } => "DUPLICATE_SEQUENCE",
            Self::UnknownOtaState { .. } => "UNKNOWN_OTA_STATE",
            Self::PendingVerifyLeft { .. } => "PENDING_VERIFY_LEFT",
            Self::ActiveNewUnbooted { .. } => "ACTIVE_NEW_UNBOOTED",
            Self::ActiveUnmonitored { .. } => "ACTIVE_UNMONITORED",
            Self::RollbackStateWithoutRollback { .. } => "ROLLBACK_STATE_WITHOUT_ROLLBACK",
            Self::LatestEntryRejected { .. } => "LATEST_ENTRY_REJECTED",
            Self::RollbackSameSlot { .. } => "ROLLBACK_SAME_SLOT",
            Self::FallbackBootsRejectedSlot { .. } => "FALLBACK_BOOTS_REJECTED_SLOT",
            Self::SeqLabelNonDefault { .. } => "SEQ_LABEL_NON_DEFAULT",
            Self::SectorTailNotErased { .. } => "SECTOR_TAIL_NOT_ERASED",
            Self::SlotWithoutPartition { .. } => "SLOT_WITHOUT_PARTITION",
            Self::OtaCountMismatch { .. } => "OTA_COUNT_MISMATCH",
            Self::DuplicateOtaSubtype { .. } => "DUPLICATE_OTA_SUBTYPE",
            Self::OtadataWithoutOtaApps => "OTADATA_WITHOUT_OTA_APPS",
        }
    }

    /// Severity of the finding.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::NoValidEntry
            | Self::EntryCrcMismatch { .. }
            | Self::UnknownOtaState { .. }
            | Self::PendingVerifyLeft { active: true, .. }
            | Self::FallbackBootsRejectedSlot { .. }
            | Self::SlotWithoutPartition { .. }
            | Self::OtaCountMismatch { .. }
            | Self::DuplicateOtaSubtype { .. } => Severity::Medium,
            Self::SequenceErasedNotBlank { .. }
            | Self::SequenceZeroWraps { .. }
            | Self::SequenceNearMax { .. }
            | Self::DuplicateSequence { .. }
            | Self::PendingVerifyLeft { active: false, .. }
            | Self::RollbackStateWithoutRollback { .. }
            | Self::LatestEntryRejected { .. }
            | Self::RollbackSameSlot { .. }
            | Self::SectorTailNotErased { .. } => Severity::Low,
            Self::OtadataErased
            | Self::NoEntryVerifies
            | Self::ActiveNewUnbooted { .. }
            | Self::ActiveUnmonitored { .. }
            | Self::SeqLabelNonDefault { .. }
            | Self::OtadataWithoutOtaApps => Severity::Info,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.code())?;
        match self {
            Self::OtadataErased => f.write_str("both entries are erased"),
            Self::NoValidEntry => f.write_str("the bootloader accepts neither entry"),
            Self::NoEntryVerifies => f.write_str("no entry holds a CRC-valid sequence"),
            Self::EntryCrcMismatch {
                entry,
                sequence,
                stored,
                computed,
            } => write!(
                f,
                "{entry} sequence {sequence}: stored CRC 0x{stored:08x}, computed 0x{computed:08x}"
            ),
            Self::SequenceErasedNotBlank { entry } => {
                write!(f, "{entry} has an erased sequence but other bytes are written")
            }
            Self::SequenceZeroWraps { entry } => {
                write!(f, "{entry} has sequence 0, which wraps in the slot computation")
            }
            Self::SequenceNearMax { entry, sequence } => {
                write!(f, "{entry} sequence 0x{sequence:08x} is close to the u32 limit")
            }
            Self::DuplicateSequence { sequence } => {
                write!(f, "both entries are valid with sequence {sequence}")
            }
            Self::UnknownOtaState { entry, raw } => {
                write!(f, "{entry} has undefined state 0x{raw:08x}")
            }
            Self::PendingVerifyLeft { entry, active } => {
                let role = if *active { "active" } else { "inactive" };
                write!(f, "{entry} ({role}) was started but never confirmed")
            }
            Self::ActiveNewUnbooted { entry } => {
                write!(f, "{entry} is active and not yet booted with rollback")
            }
            Self::ActiveUnmonitored { entry } => {
                write!(f, "{entry} is active without first-boot monitoring")
            }
            Self::RollbackStateWithoutRollback { entry, state } => {
                write!(f, "{entry} is {state} although rollback is disabled")
            }
            Self::LatestEntryRejected { entry, state } => {
                write!(f, "{entry} has the highest sequence but is {state}")
            }
            Self::RollbackSameSlot { slot } => {
                write!(f, "both valid entries select ota_{slot}")
            }
            Self::FallbackBootsRejectedSlot { entry, slot } => {
                write!(f, "the default app ota_{slot} is the slot rejected by {entry}")
            }
            Self::SeqLabelNonDefault { entry } => {
                write!(f, "{entry} has a non-erased seq_label")
            }
            Self::SectorTailNotErased { entry } => {
                write!(f, "bytes after {entry} in its sector are not erased")
            }
            Self::SlotWithoutPartition { entry, slot } => {
                write!(f, "{entry} selects ota_{slot}, which has no partition")
            }
            Self::OtaCountMismatch {
                bootloader,
                app_api,
            } => write!(
                f,
                "the bootloader counts {bootloader} OTA apps, the app API {app_api}"
            ),
            Self::DuplicateOtaSubtype { slots } => {
                write!(f, "duplicated ota_N subtypes, slot mask 0x{slots:04x}")
            }
            Self::OtadataWithoutOtaApps => {
                f.write_str("an entry is CRC-valid but there are no OTA app partitions")
            }
        }
    }
}

/// Fixed-capacity list of findings ([`MAX_FINDINGS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FindingList {
    items: [Option<Finding>; MAX_FINDINGS],
    len: usize,
    dropped: usize,
}

impl FindingList {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; MAX_FINDINGS],
            len: 0,
            dropped: 0,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The findings, in the order they were made.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when there is no finding.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit. Expected to be 0; see [`MAX_FINDINGS`].
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// The highest severity, or `None` when there is no finding.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn list_is_bounded() {
        let mut list = FindingList::new();
        assert!(list.is_empty());
        assert_eq!(list.max_severity(), None);
        for _ in 0..MAX_FINDINGS {
            list.push(Finding::OtadataErased);
        }
        assert_eq!(list.len(), MAX_FINDINGS);
        assert_eq!(list.dropped(), 0);
        list.push(Finding::NoValidEntry);
        assert_eq!(list.len(), MAX_FINDINGS);
        assert_eq!(list.dropped(), 1);
        assert_eq!(list.iter().count(), MAX_FINDINGS);
        assert_eq!(list.max_severity(), Some(Severity::Info));
    }

    #[test]
    fn severity_order() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
    }

    #[test]
    fn pending_severity_depends_on_role() {
        let finding = |active| Finding::PendingVerifyLeft {
            entry: EntryIndex::First,
            active,
        };
        assert_eq!(finding(true).severity(), Severity::Medium);
        assert_eq!(finding(false).severity(), Severity::Low);
    }

    #[test]
    fn display_starts_with_code() {
        let f = Finding::LatestEntryRejected {
            entry: EntryIndex::Second,
            state: OtaImageState::Aborted,
        };
        assert_eq!(
            f.to_string(),
            "LATEST_ENTRY_REJECTED: otadata[1] has the highest sequence but is ABORTED"
        );
        let f = Finding::EntryCrcMismatch {
            entry: EntryIndex::First,
            sequence: 1,
            stored: 0,
            computed: 0x4743_989A,
        };
        assert_eq!(
            f.to_string(),
            "ENTRY_CRC_MISMATCH: otadata[0] sequence 1: stored CRC 0x00000000, computed 0x4743989a"
        );
    }
}
