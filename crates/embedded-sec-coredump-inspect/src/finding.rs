//! Findings with stable codes.

use core::fmt;

use crate::chip::ChipId;
use crate::elf::MAX_PROGRAM_HEADERS;
use crate::header::{ChecksumKind, DumpVersion};
use crate::integrity::NotCheckedReason;
use crate::memory::MemoryKind;
use crate::note::{NoteKind, MAX_NOTES, MAX_TASKS};

/// Capacity of [`FindingList`]. `docs/design.md` derives an upper bound of 52 per report.
pub const MAX_FINDINGS: usize = 56;

/// Severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Information.
    Info,
    /// Minor or unusual.
    Low,
    /// Should be looked at.
    Medium,
    /// Discloses data, or prevents a statement about it.
    High,
}

/// Limit that made a report incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Limit {
    /// [`crate::MAX_PROGRAM_HEADERS`].
    ProgramHeaders,
    /// [`crate::MAX_NOTES`].
    Notes,
    /// [`crate::MAX_TASKS`].
    Tasks,
}

/// One finding. Values are offsets, counts and sizes, never captured memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding {
    /// The partition is erased.
    NoDump,
    /// Part of the partition was not supplied and may hold data. Also raised for an erased input
    /// if the partition size is not a whole number of 4 KiB sectors.
    InputIncomplete {
        /// Bytes supplied.
        supplied: u32,
    },
    /// The input is longer than the stated partition. The rest was not analysed. If it is not
    /// erased, an erased partition gives [`crate::Posture::Undetermined`], because the stated size
    /// may be wrong.
    InputBeyondPartition {
        /// Ignored bytes.
        ignored: u32,
    },
    /// Data outside the current image, for example of an older dump. ESP-IDF erases only the
    /// sectors that a new dump needs.
    ResidualData {
        /// Offset of the first such byte in the input.
        offset: u32,
        /// Number of bytes that are not erased.
        bytes: u32,
    },
    /// Dump data on a device meant for production.
    DumpInProduction,
    /// Dump data in a partition that is not encrypted, according to the caller.
    ReadableWithoutEncryption,
    /// Dump data, and the caller did not state how the partition is protected.
    EncryptionUnknown,
    /// Data is present but could not be analysed. Assume that it discloses RAM.
    ContentUnreadable,
    /// The dump covers task control blocks and stacks, as every ESP-IDF dump does.
    TaskStacksCaptured {
        /// Number of task status notes.
        tasks: u32,
        /// Bytes recognised as control blocks and stacks.
        bytes: u64,
    },
    /// The dump covers memory beyond control blocks and recognisable stacks.
    ExtraRamCaptured {
        /// Kind of memory.
        memory: MemoryKind,
        /// Number of segments.
        segments: u32,
        /// Bytes present in the input.
        bytes: u64,
    },
    /// ELF file without the core dump container.
    BareElf,
    /// Known format that this crate does not analyse.
    UnsupportedVersion(DumpVersion),
    /// Unknown format, foreign data or an encrypted dump.
    UnknownVersion {
        /// Low half of the version word.
        version: u16,
    },
    /// Chip id without a known meaning.
    UnknownChip {
        /// Raw id.
        chip: u16,
    },
    /// The stated length cannot hold the header and the checksum.
    LengthInvalid {
        /// Stated length.
        data_len: u32,
    },
    /// The stated length is larger than the partition.
    LengthExceedsPartition {
        /// Stated length.
        data_len: u32,
        /// Size of the partition.
        partition_size: u32,
    },
    /// The input ends before the image does.
    Truncated {
        /// Stated length.
        needed: u32,
        /// Bytes supplied.
        actual: u32,
    },
    /// The checksum does not match: the image is damaged or was changed.
    IntegrityFailed(ChecksumKind),
    /// The checksum was not checked.
    IntegrityNotChecked(NotCheckedReason),
    /// No usable ELF32 little-endian header where one must be.
    ElfHeaderInvalid,
    /// The ELF file is not a core file.
    ElfTypeUnexpected {
        /// `e_type`.
        file_type: u16,
    },
    /// The ELF machine is not one ESP-IDF writes, or does not fit the chip id.
    MachineMismatch {
        /// `e_machine`.
        machine: u16,
    },
    /// The program header table runs past the data.
    ProgramHeadersTruncated {
        /// Stated number.
        declared: u32,
        /// Complete headers in the data.
        present: u32,
    },
    /// Segments whose data is not completely in the input.
    SegmentBeyondData {
        /// Number of segments.
        count: u32,
    },
    /// Segments that share file bytes with a header or an earlier segment, or are out of order.
    SegmentFileOverlap {
        /// Number of segments.
        count: u32,
    },
    /// Segments that run past the 32-bit address space.
    SegmentAddressOverflow {
        /// Number of segments.
        count: u32,
    },
    /// Memory segments with different sizes in file and memory.
    SegmentSizeMismatch {
        /// Number of segments.
        count: u32,
    },
    /// Memory segments with common addresses. Normal if the dump includes all of DRAM.
    SegmentAddressOverlap {
        /// Number of pairs.
        pairs: u32,
    },
    /// Program headers that are neither load nor note.
    UnknownSegments {
        /// Number of headers.
        count: u32,
    },
    /// Notes that do not fit into their segment or lack required fields.
    NoteMalformed {
        /// Number of notes.
        count: u32,
    },
    /// No note of a kind that every dump has was found.
    NoteMissing(NoteKind),
    /// More than one note of a kind that must be unique. The first one was used.
    NoteDuplicate(NoteKind),
    /// Notes with a name or type this crate does not know.
    UnknownNotes {
        /// Number of notes.
        count: u32,
    },
    /// The version word in the application info note differs from the one in the header.
    NoteVersionMismatch {
        /// Version word in the note.
        note: u32,
        /// Version word in the header.
        header: u32,
    },
    /// The dump does not say which application wrote it.
    AppHashMissing,
    /// The application hash is not 8 to 64 hex digits with a terminating NUL.
    AppHashMalformed,
    /// ESP-IDF could not identify the crashed task.
    CrashedTaskUnknown,
    /// The crashed task has no status note among those read.
    CrashedTaskNotListed {
        /// Handle of the task.
        handle: u32,
    },
    /// ESP-IDF replaced damaged stacks with a constant frame. Those stacks are not in the dump.
    TaskStackCorrupted {
        /// Number of segments.
        count: u32,
    },
    /// Listed tasks whose control block or stack is in no segment.
    TaskMemoryMissing {
        /// Number of tasks.
        count: u32,
    },
    /// The dump has a panic text, which may quote data. See [`crate::panic_reason()`].
    PanicReasonPresent {
        /// Length in bytes.
        bytes: u32,
    },
    /// A limit was reached: the report does not cover everything in the dump.
    LimitReached(Limit),
}

impl Finding {
    /// Stable machine-readable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NoDump => "NO_DUMP",
            Self::InputIncomplete { .. } => "INPUT_INCOMPLETE",
            Self::InputBeyondPartition { .. } => "INPUT_BEYOND_PARTITION",
            Self::ResidualData { .. } => "RESIDUAL_DATA",
            Self::DumpInProduction => "DUMP_IN_PRODUCTION",
            Self::ReadableWithoutEncryption => "READABLE_WITHOUT_ENCRYPTION",
            Self::EncryptionUnknown => "ENCRYPTION_UNKNOWN",
            Self::ContentUnreadable => "CONTENT_UNREADABLE",
            Self::TaskStacksCaptured { .. } => "TASK_STACKS_CAPTURED",
            Self::ExtraRamCaptured { .. } => "EXTRA_RAM_CAPTURED",
            Self::BareElf => "BARE_ELF",
            Self::UnsupportedVersion(_) => "UNSUPPORTED_VERSION",
            Self::UnknownVersion { .. } => "UNKNOWN_VERSION",
            Self::UnknownChip { .. } => "UNKNOWN_CHIP",
            Self::LengthInvalid { .. } => "LENGTH_INVALID",
            Self::LengthExceedsPartition { .. } => "LENGTH_EXCEEDS_PARTITION",
            Self::Truncated { .. } => "TRUNCATED",
            Self::IntegrityFailed(_) => "INTEGRITY_FAILED",
            Self::IntegrityNotChecked(_) => "INTEGRITY_NOT_CHECKED",
            Self::ElfHeaderInvalid => "ELF_HEADER_INVALID",
            Self::ElfTypeUnexpected { .. } => "ELF_TYPE_UNEXPECTED",
            Self::MachineMismatch { .. } => "MACHINE_MISMATCH",
            Self::ProgramHeadersTruncated { .. } => "PROGRAM_HEADERS_TRUNCATED",
            Self::SegmentBeyondData { .. } => "SEGMENT_BEYOND_DATA",
            Self::SegmentFileOverlap { .. } => "SEGMENT_FILE_OVERLAP",
            Self::SegmentAddressOverflow { .. } => "SEGMENT_ADDRESS_OVERFLOW",
            Self::SegmentSizeMismatch { .. } => "SEGMENT_SIZE_MISMATCH",
            Self::SegmentAddressOverlap { .. } => "SEGMENT_ADDRESS_OVERLAP",
            Self::UnknownSegments { .. } => "UNKNOWN_SEGMENTS",
            Self::NoteMalformed { .. } => "NOTE_MALFORMED",
            Self::NoteMissing(_) => "NOTE_MISSING",
            Self::NoteDuplicate(_) => "NOTE_DUPLICATE",
            Self::UnknownNotes { .. } => "UNKNOWN_NOTES",
            Self::NoteVersionMismatch { .. } => "NOTE_VERSION_MISMATCH",
            Self::AppHashMissing => "APP_HASH_MISSING",
            Self::AppHashMalformed => "APP_HASH_MALFORMED",
            Self::CrashedTaskUnknown => "CRASHED_TASK_UNKNOWN",
            Self::CrashedTaskNotListed { .. } => "CRASHED_TASK_NOT_LISTED",
            Self::TaskStackCorrupted { .. } => "TASK_STACK_CORRUPTED",
            Self::TaskMemoryMissing { .. } => "TASK_MEMORY_MISSING",
            Self::PanicReasonPresent { .. } => "PANIC_REASON_PRESENT",
            Self::LimitReached(_) => "LIMIT_REACHED",
        }
    }

    /// Severity.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::DumpInProduction
            | Self::ReadableWithoutEncryption
            | Self::ContentUnreadable
            | Self::IntegrityFailed(_) => Severity::High,
            Self::ResidualData { .. }
            | Self::TaskStacksCaptured { .. }
            | Self::ExtraRamCaptured { .. }
            | Self::UnsupportedVersion(_)
            | Self::UnknownVersion { .. }
            | Self::LengthInvalid { .. }
            | Self::LengthExceedsPartition { .. }
            | Self::Truncated { .. }
            | Self::IntegrityNotChecked(_)
            | Self::ElfHeaderInvalid
            | Self::MachineMismatch { .. }
            | Self::ProgramHeadersTruncated { .. }
            | Self::SegmentBeyondData { .. }
            | Self::SegmentFileOverlap { .. }
            | Self::SegmentAddressOverflow { .. }
            | Self::NoteMalformed { .. }
            | Self::NoteMissing(_)
            | Self::LimitReached(_) => Severity::Medium,
            Self::InputIncomplete { .. }
            | Self::InputBeyondPartition { .. }
            | Self::UnknownChip { .. }
            | Self::ElfTypeUnexpected { .. }
            | Self::SegmentSizeMismatch { .. }
            | Self::UnknownSegments { .. }
            | Self::NoteDuplicate(_)
            | Self::NoteVersionMismatch { .. }
            | Self::AppHashMissing
            | Self::AppHashMalformed
            | Self::CrashedTaskUnknown
            | Self::CrashedTaskNotListed { .. }
            | Self::TaskStackCorrupted { .. }
            | Self::TaskMemoryMissing { .. }
            | Self::PanicReasonPresent { .. } => Severity::Low,
            Self::NoDump
            | Self::EncryptionUnknown
            | Self::BareElf
            | Self::SegmentAddressOverlap { .. }
            | Self::UnknownNotes { .. } => Severity::Info,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.code())?;
        match *self {
            Self::NoDump => f.write_str("the partition is erased"),
            Self::InputIncomplete { supplied } => write!(
                f,
                "only {supplied} bytes of the partition were supplied; the rest may hold data"
            ),
            Self::InputBeyondPartition { ignored } => {
                write!(f, "{ignored} bytes behind the partition were ignored")
            }
            Self::ResidualData { offset, bytes } => write!(
                f,
                "{bytes} bytes outside the current image are not erased, first at offset \
                 {offset:#x}; possibly an older dump"
            ),
            Self::DumpInProduction => f.write_str("dump data on a device meant for production"),
            Self::ReadableWithoutEncryption => {
                f.write_str("anyone who can read the flash chip can read the dump data")
            }
            Self::EncryptionUnknown => {
                f.write_str("protection of the partition not stated; it may be readable")
            }
            Self::ContentUnreadable => {
                f.write_str("data present but not analysable; assume that it discloses RAM")
            }
            Self::TaskStacksCaptured { tasks, bytes } => write!(
                f,
                "the dump covers task control blocks and stacks ({tasks} tasks, {bytes} bytes)"
            ),
            Self::ExtraRamCaptured {
                memory,
                segments,
                bytes,
            } => write!(
                f,
                "further memory: {} ({segments} segments, {bytes} bytes)",
                memory.name()
            ),
            Self::BareElf => f.write_str("ELF file without core dump header and checksum"),
            Self::UnsupportedVersion(version) => write!(
                f,
                "binary format {:#06x} is known but not analysed",
                version.to_raw()
            ),
            Self::UnknownVersion { version } => write!(
                f,
                "unknown format {version:#06x}; other data or an encrypted dump"
            ),
            Self::UnknownChip { chip } => write!(f, "unknown chip id {chip:#06x}"),
            Self::LengthInvalid { data_len } => write!(
                f,
                "stated length {data_len} cannot hold header and checksum"
            ),
            Self::LengthExceedsPartition {
                data_len,
                partition_size,
            } => write!(
                f,
                "stated length {data_len} exceeds the partition size {partition_size}"
            ),
            Self::Truncated { needed, actual } => {
                write!(f, "image has {needed} bytes, only {actual} supplied")
            }
            Self::IntegrityFailed(kind) => write!(
                f,
                "{} does not match; the image is damaged or was changed",
                checksum_name(kind)
            ),
            Self::IntegrityNotChecked(reason) => f.write_str(match reason {
                NotCheckedReason::FeatureDisabled => "built without SHA-256 support",
                NotCheckedReason::Truncated => "covered range or checksum missing",
                NotCheckedReason::LengthInvalid => "stated length invalid",
                NotCheckedReason::UnknownFormat => "unknown format",
                NotCheckedReason::NoChecksumField => "no checksum in a bare ELF file",
                NotCheckedReason::ChecksumMaybeAbsent => {
                    "no matching CRC-32; normal for ESP-IDF v4.0 over UART, otherwise damaged"
                }
                NotCheckedReason::NoDump => "no dump",
            }),
            Self::ElfHeaderInvalid => f.write_str("no usable ELF32 little-endian header"),
            Self::ElfTypeUnexpected { file_type } => {
                write!(f, "ELF type {file_type} is not a core file")
            }
            Self::MachineMismatch { machine } => {
                write!(f, "ELF machine {machine:#06x} does not fit the chip")
            }
            Self::ProgramHeadersTruncated { declared, present } => {
                write!(f, "{declared} program headers stated, {present} present")
            }
            Self::SegmentBeyondData { count } => {
                write!(f, "{count} segments are not completely in the input")
            }
            Self::SegmentFileOverlap { count } => {
                write!(f, "{count} segments overlap in the file or are out of order")
            }
            Self::SegmentAddressOverflow { count } => {
                write!(f, "{count} segments run past the address space")
            }
            Self::SegmentSizeMismatch { count } => {
                write!(f, "{count} segments differ in file and memory size")
            }
            Self::SegmentAddressOverlap { pairs } => {
                write!(f, "{pairs} pairs of segments share addresses")
            }
            Self::UnknownSegments { count } => {
                write!(f, "{count} program headers of unexpected type")
            }
            Self::NoteMalformed { count } => write!(f, "{count} malformed notes"),
            Self::NoteMissing(kind) => write!(f, "no {} note found", kind.name()),
            Self::NoteDuplicate(kind) => write!(f, "more than one {} note", kind.name()),
            Self::UnknownNotes { count } => write!(f, "{count} notes of unknown kind"),
            Self::NoteVersionMismatch { note, header } => write!(
                f,
                "version word {note:#010x} in the notes, {header:#010x} in the header"
            ),
            Self::AppHashMissing => f.write_str("no application hash"),
            Self::AppHashMalformed => f.write_str("application hash is not valid hex text"),
            Self::CrashedTaskUnknown => f.write_str("ESP-IDF could not identify the task"),
            Self::CrashedTaskNotListed { handle } => {
                write!(f, "crashed task {handle:#010x} has no status note")
            }
            Self::TaskStackCorrupted { count } => {
                write!(f, "{count} damaged stacks were replaced by a constant frame")
            }
            Self::TaskMemoryMissing { count } => write!(
                f,
                "control block or stack of {count} listed tasks not in the dump"
            ),
            Self::PanicReasonPresent { bytes } => {
                write!(f, "panic text of {bytes} bytes, may quote data")
            }
            Self::LimitReached(limit) => match limit {
                Limit::ProgramHeaders => {
                    write!(f, "more than {MAX_PROGRAM_HEADERS} program headers")
                }
                Limit::Notes => write!(f, "more than {MAX_NOTES} notes"),
                Limit::Tasks => write!(f, "more than {MAX_TASKS} tasks"),
            },
        }
    }
}

const fn checksum_name(kind: ChecksumKind) -> &'static str {
    match kind {
        ChecksumKind::Crc32 => "CRC-32",
        ChecksumKind::Sha256 => "SHA-256",
    }
}

/// Finding for a chip id, if it is unknown.
pub(crate) const fn unknown_chip(chip: ChipId) -> Option<Finding> {
    match chip {
        ChipId::Unknown(chip) => Some(Finding::UnknownChip { chip }),
        _ => None,
    }
}

/// Fixed-capacity list of findings.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FindingList {
    items: [Option<Finding>; MAX_FINDINGS],
    len: usize,
    dropped: u32,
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
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len += 1;
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// Findings in the order in which they were raised.
    pub fn iter(&self) -> FindingIter<'_> {
        FindingIter {
            inner: self.items.iter().flatten(),
        }
    }

    /// Number of findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if there are none.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit. Always 0 by design.
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Highest severity, `None` for an empty list.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }
}

impl fmt::Debug for FindingList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> IntoIterator for &'a FindingList {
    type Item = &'a Finding;
    type IntoIter = FindingIter<'a>;

    fn into_iter(self) -> FindingIter<'a> {
        self.iter()
    }
}

/// Iterator over a [`FindingList`].
#[derive(Debug, Clone)]
pub struct FindingIter<'a> {
    inner: core::iter::Flatten<core::slice::Iter<'a, Option<Finding>>>,
}

impl<'a> Iterator for FindingIter<'a> {
    type Item = &'a Finding;

    fn next(&mut self) -> Option<&'a Finding> {
        self.inner.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl core::iter::FusedIterator for FindingIter<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::ToString;

    #[test]
    fn display_starts_with_the_code() {
        for finding in [
            Finding::NoDump,
            Finding::UnsupportedVersion(DumpVersion::Binary2),
            Finding::IntegrityNotChecked(NotCheckedReason::FeatureDisabled),
            Finding::LimitReached(Limit::Notes),
        ] {
            assert!(finding
                .to_string()
                .starts_with(&format!("{}: ", finding.code())));
        }
        assert_eq!(
            Finding::UnsupportedVersion(DumpVersion::Binary2).to_string(),
            "UNSUPPORTED_VERSION: binary format 0x0002 is known but not analysed"
        );
    }

    #[test]
    fn severities_are_ordered() {
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);
    }

    #[test]
    fn list_counts_what_does_not_fit() {
        let mut list = FindingList::new();
        assert!(list.is_empty());
        assert_eq!(list.max_severity(), None);
        for _ in 0..MAX_FINDINGS {
            list.push(Finding::NoDump);
        }
        list.push(Finding::ContentUnreadable);
        assert_eq!(list.len(), MAX_FINDINGS);
        assert_eq!(list.iter().count(), MAX_FINDINGS);
        assert_eq!(list.dropped(), 1);
        assert_eq!(list.max_severity(), Some(Severity::Info));
    }
}
