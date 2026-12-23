//! The assessment: presence, integrity, structure and disclosure.

use crate::bytes::saturating_u32;
use crate::chip::ChipId;
use crate::context::{Context, DeviceStage, FlashProtection};
use crate::elf::{
    CoreFile, CoreFileSummary, ProgramHeader, ET_CORE, MAX_PROGRAM_HEADERS, PT_LOAD, PT_NOTE,
    PT_NULL,
};
use crate::error::Error;
use crate::finding::{unknown_chip, Finding, FindingList, Limit};
use crate::header::{ChecksumKind, DumpVersion, Header};
use crate::image::{Content, Image};
use crate::integrity::{check, Integrity, NotCheckedReason};
use crate::memory::{MemoryKind, MemorySummary, MAX_OVERLAP_SEGMENTS};
use crate::note::{AppHash, CrashedTask, HashField, NoteFacts, NoteKind, NoteSummary, MAX_TASKS};
use crate::segment::SegmentRole;

/// Flash erase unit. A partition consists of whole sectors.
const SECTOR_SIZE: usize = 4096;
/// `esp_core_dump_image_erase` writes 16 bytes: the blank word and three zero words.
const ERASE_MARKER_ZEROS: usize = 12;
/// ESP-IDF v4.4 to v5.5 write the CRC-32 in a zero-filled block of 32 bytes.
const CRC_BLOCK_ZEROS: usize = 28;

/// Overall answer to "is there a dump".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Posture {
    /// The whole partition is erased. Nothing is disclosed.
    NoDump,
    /// The supplied part is erased, but it is not a whole partition, or data behind the stated
    /// partition size suggests that the size is wrong.
    Undetermined,
    /// The header is erased, but other bytes are not.
    ResidualData,
    /// A dump whose ELF part could be read, possibly damaged; see the findings.
    Dump,
    /// Data is present that this crate cannot analyse.
    Unreadable,
}

/// Result of [`inspect()`].
///
/// Contains no captured memory. Addresses, task handles and the application hash are still
/// internal information about the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report {
    /// Overall answer.
    pub posture: Posture,
    /// Image header. `None` for an erased header and for a bare ELF file.
    pub header: Option<Header>,
    /// Checksum result.
    pub integrity: Integrity,
    /// ELF header, if the ELF part could be read.
    pub core_file: Option<CoreFileSummary>,
    /// Number of notes per kind.
    pub notes: NoteSummary,
    /// Task that was running when the dump was written.
    pub crashed_task: CrashedTask,
    /// EXCCAUSE of the crash. Xtensa only. ESP-IDF adds 64 to its own panic causes.
    pub exception_cause: Option<u32>,
    /// Whether the crash happened in an interrupt. Not stored before ESP-IDF v5.2.
    pub in_interrupt: Option<bool>,
    /// Start of the application's ELF SHA-256.
    pub app_hash: Option<AppHash>,
    /// Length of the panic text. The text itself needs [`crate::panic_reason()`].
    pub panic_reason_len: Option<u32>,
    /// Totals over the captured memory.
    pub memory: MemorySummary,
    /// Findings.
    pub findings: FindingList,
}

impl Report {
    /// `false` only if the whole partition is erased, as far as input and context show.
    ///
    /// Damaged, unknown and incomplete inputs count as disclosing. A partition size that is too
    /// small cannot be noticed if the input ends there too.
    #[must_use]
    pub const fn may_disclose(&self) -> bool {
        !matches!(self.posture, Posture::NoDump)
    }

    /// Number of tasks in the dump, including those beyond [`crate::MAX_TASKS`].
    #[must_use]
    pub const fn task_count(&self) -> u32 {
        self.notes.task_status
    }

    const fn new() -> Self {
        Self {
            posture: Posture::Unreadable,
            header: None,
            integrity: Integrity::NotChecked(NotCheckedReason::NoDump),
            core_file: None,
            notes: NoteSummary {
                task_status: 0,
                app_info: 0,
                extra_info: 0,
                panic_details: 0,
                unknown: 0,
                malformed: 0,
            },
            crashed_task: CrashedTask::NotStated,
            exception_cause: None,
            in_interrupt: None,
            app_hash: None,
            panic_reason_len: None,
            memory: MemorySummary::EMPTY,
            findings: FindingList::new(),
        }
    }

    fn push(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    /// Push a finding that carries a count, unless the count is 0.
    fn push_count(&mut self, count: u32, finding: fn(u32) -> Finding) {
        if count > 0 {
            self.push(finding(count));
        }
    }
}

/// Assess a supplied core dump image.
///
/// `image` is one of:
///
/// - the bytes of the core dump partition, whole or cut after the dump;
/// - the decoded bytes of a dump printed over UART. ESP-IDF encodes every chunk as its own
///   Base64 line, so decode line by line and join the results;
/// - an ELF core file saved without the container.
///
/// # Errors
///
/// [`Error::Truncated`] if fewer than 8 bytes are usable. All other defects are findings.
pub fn inspect(image: &[u8], context: &Context) -> Result<Report, Error> {
    let supplied = image;
    let image = Image::open(supplied, context)?;
    let mut report = Report::new();

    let behind = supplied.get(image.bytes.len()..).unwrap_or(&[]);
    report.push_count(saturating_u32(behind.len()), |ignored| {
        Finding::InputBeyondPartition { ignored }
    });
    let incomplete = is_incomplete(image.bytes.len(), context, &image.content);
    if incomplete {
        report.push(Finding::InputIncomplete {
            supplied: saturating_u32(image.bytes.len()),
        });
    }

    match &image.content {
        Content::Blank => {
            // The first word is erased. Behind it, only the erase marker may have zeros.
            report.posture = if report_residue(&mut report, image.bytes, 4, ERASE_MARKER_ZEROS) {
                Posture::ResidualData
            } else if incomplete || behind.iter().any(|&byte| byte != 0xFF) {
                // Data behind the partition: its stated size may be too small.
                Posture::Undetermined
            } else {
                report.push(Finding::NoDump);
                Posture::NoDump
            };
        }
        Content::BareElf => {
            report.push(Finding::BareElf);
            report.integrity = Integrity::NotChecked(NotCheckedReason::NoChecksumField);
        }
        Content::Container(header) => {
            report.header = Some(*header);
            report.integrity = check(image.bytes, header);
            assess_header(&mut report, image.bytes, header, context);
        }
    }

    if !matches!(image.content, Content::Blank) {
        match report.integrity {
            Integrity::Valid(_) => {}
            Integrity::Mismatch(kind) => report.push(Finding::IntegrityFailed(kind)),
            Integrity::NotChecked(reason) => report.push(Finding::IntegrityNotChecked(reason)),
        }
        if let Some(core) = image.core_file() {
            report.posture = Posture::Dump;
            assess_core(&mut report, core, image.chip());
        } else {
            report.posture = Posture::Unreadable;
            if report.header.map_or(true, |header| header.version.is_elf()) {
                report.push(Finding::ElfHeaderInvalid);
            }
            report.push(Finding::ContentUnreadable);
        }
    }

    if !matches!(report.posture, Posture::NoDump | Posture::Undetermined) {
        assess_exposure(&mut report, context);
    }
    Ok(report)
}

/// `true` if the partition has bytes that were not supplied.
fn is_incomplete(len: usize, context: &Context, content: &Content) -> bool {
    // Only an erased input needs whole sectors: a dump may be cut behind its end.
    let partial_sector = matches!(content, Content::Blank) && len % SECTOR_SIZE != 0;
    // On a 16-bit target the size may not fit, then the input cannot be complete either.
    let too_short = context
        .partition_size()
        .is_some_and(|size| usize::try_from(size).map_or(true, |size| len < size));
    partial_sector || too_short
}

/// Report bytes from `start` on that are not erased. The first `zeros` of them may be 0.
/// Returns whether there are any.
fn report_residue(report: &mut Report, bytes: &[u8], start: usize, zeros: usize) -> bool {
    let mut first = None;
    let mut count = 0usize;
    for (index, &byte) in bytes.iter().enumerate().skip(start) {
        let erased = byte == 0xFF || (byte == 0 && index - start < zeros);
        if !erased {
            first = first.or(Some(index));
            count += 1;
        }
    }
    if let Some(offset) = first {
        report.push(Finding::ResidualData {
            offset: saturating_u32(offset),
            bytes: saturating_u32(count),
        });
    }
    first.is_some()
}

fn assess_header(report: &mut Report, bytes: &[u8], header: &Header, context: &Context) {
    if let DumpVersion::Unknown(version) = header.version {
        // Chip id and length mean nothing if the format is unknown.
        report.push(Finding::UnknownVersion { version });
        return;
    }
    if !header.version.is_elf() {
        report.push(Finding::UnsupportedVersion(header.version));
    }
    if let Some(finding) = unknown_chip(header.chip) {
        report.push(finding);
    }

    let data_len = header.data_len;
    if header.covered_len().is_none() {
        report.push(Finding::LengthInvalid { data_len });
        return;
    }
    if let Some(partition_size) = context.partition_size().filter(|&size| data_len > size) {
        report.push(Finding::LengthExceedsPartition {
            data_len,
            partition_size,
        });
        return;
    }
    match usize::try_from(data_len) {
        Ok(end) if end <= bytes.len() => {
            let zeros = match header.version.checksum() {
                Some(ChecksumKind::Crc32) => CRC_BLOCK_ZEROS,
                _ => 0,
            };
            report_residue(report, bytes, end, zeros);
        }
        _ => report.push(Finding::Truncated {
            needed: data_len,
            actual: saturating_u32(bytes.len()),
        }),
    }
}

fn assess_exposure(report: &mut Report, context: &Context) {
    if context.device_stage() == DeviceStage::Production {
        report.push(Finding::DumpInProduction);
    }
    match context.flash_protection() {
        FlashProtection::Unknown => report.push(Finding::EncryptionUnknown),
        FlashProtection::PartitionEncrypted => {}
        FlashProtection::EncryptionDisabled | FlashProtection::PartitionNotEncrypted => {
            report.push(Finding::ReadableWithoutEncryption);
        }
    }
}

fn assess_core(report: &mut Report, core: CoreFile<'_>, chip: Option<ChipId>) {
    let summary = core.summary();
    report.core_file = Some(summary);
    if summary.file_type != ET_CORE {
        report.push(Finding::ElfTypeUnexpected {
            file_type: summary.file_type,
        });
    }
    let expected = chip.and_then(ChipId::architecture);
    let machine_fits = match core.architecture() {
        None => false,
        Some(actual) => expected.map_or(true, |expected| expected == actual),
    };
    if !machine_fits {
        report.push(Finding::MachineMismatch {
            machine: summary.machine,
        });
    }
    let present = core.present_headers();
    if present < usize::from(summary.program_headers) {
        report.push(Finding::ProgramHeadersTruncated {
            declared: u32::from(summary.program_headers),
            present: saturating_u32(present),
        });
    }
    if present > MAX_PROGRAM_HEADERS {
        report.push(Finding::LimitReached(Limit::ProgramHeaders));
    }

    let facts = NoteFacts::collect(core);
    assess_notes(report, &facts);
    assess_segments(report, core, chip, &facts);
}

fn assess_notes(report: &mut Report, facts: &NoteFacts) {
    let notes = facts.summary;
    report.notes = notes;
    report.crashed_task = facts.crashed_task();
    report.exception_cause = facts.exception_cause;
    report.in_interrupt = facts.in_interrupt;
    report.panic_reason_len = facts.panic_reason_len;

    if facts.limit_reached {
        report.push(Finding::LimitReached(Limit::Notes));
    }
    if facts.tasks.overflowed() {
        report.push(Finding::LimitReached(Limit::Tasks));
    }
    report.push_count(notes.malformed, |count| Finding::NoteMalformed { count });
    report.push_count(notes.unknown, |count| Finding::UnknownNotes { count });
    for (kind, count) in [
        (NoteKind::TaskStatus, notes.task_status),
        (NoteKind::AppInfo, notes.app_info),
        (NoteKind::ExtraInfo, notes.extra_info),
    ] {
        if count == 0 {
            report.push(Finding::NoteMissing(kind));
        } else if count > 1 && kind != NoteKind::TaskStatus {
            report.push(Finding::NoteDuplicate(kind));
        }
    }

    if let (Some(note), Some(header)) = (facts.version_word, report.header) {
        let header = header.version_word();
        if note != header {
            report.push(Finding::NoteVersionMismatch { note, header });
        }
    }
    match facts.app_hash {
        HashField::Present(hash) => report.app_hash = Some(hash),
        HashField::Missing => report.push(Finding::AppHashMissing),
        HashField::Malformed => report.push(Finding::AppHashMalformed),
    }
    match report.crashed_task {
        CrashedTask::Unidentified => report.push(Finding::CrashedTaskUnknown),
        CrashedTask::Task {
            handle,
            index: None,
        } => report.push(Finding::CrashedTaskNotListed { handle }),
        CrashedTask::NotStated | CrashedTask::Task { .. } => {}
    }
    if let Some(bytes) = facts.panic_reason_len {
        report.push(Finding::PanicReasonPresent { bytes });
    }
}

/// Which parts of a task were found in a segment.
#[derive(Clone, Copy)]
struct Coverage {
    control_block: bool,
    stack: bool,
}

fn assess_segments(
    report: &mut Report,
    core: CoreFile<'_>,
    chip: Option<ChipId>,
    facts: &NoteFacts,
) {
    let tasks = facts.tasks.as_slice();
    let mut coverage = [Coverage {
        control_block: false,
        stack: false,
    }; MAX_TASKS];
    let mut memory = MemorySummary::EMPTY;
    // At most MAX_PROGRAM_HEADERS iterations, so the counters cannot overflow.
    let (mut beyond, mut file_overlaps, mut overflows, mut size_mismatches) = (0, 0, 0, 0);
    let (mut unknown, mut placeholders) = (0, 0);
    let mut previous_end = core.table_end();

    for header in core.program_headers() {
        match header.kind {
            PT_NULL => continue,
            PT_LOAD | PT_NOTE => {}
            _ => {
                unknown += 1;
                continue;
            }
        }
        if header.file_size != 0 {
            if header.file_end() > core.data_len() {
                beyond += 1;
            }
            if u64::from(header.offset) < previous_end {
                file_overlaps += 1;
            }
            previous_end = previous_end.max(header.file_end());
        }
        if header.kind == PT_NOTE {
            continue;
        }

        memory.load_segments += 1;
        if header.memory_size != header.file_size {
            size_mismatches += 1;
        }
        if header.address_end() > 1 << 32 {
            overflows += 1;
        }
        for (task, coverage) in tasks.iter().zip(&mut coverage) {
            coverage.control_block |= header.contains(task.handle);
            coverage.stack |= task.stack_pointer.is_some_and(|sp| header.contains(sp));
        }
        let role = SegmentRole::of(&header, tasks, &core);
        if role == SegmentRole::PlaceholderStack {
            placeholders += 1;
        }
        add_segment(&mut memory, &header, role, chip, core.segment_data(&header));
    }
    memory.overlapping_pairs = overlapping_pairs(core);

    let missing = tasks
        .iter()
        .zip(&coverage)
        .filter(|(task, found)| {
            !found.control_block || (task.stack_pointer.is_some() && !found.stack)
        })
        .count();

    report.memory = memory;
    report.push(Finding::TaskStacksCaptured {
        tasks: facts.summary.task_status,
        bytes: memory
            .control_block_bytes
            .saturating_add(memory.stack_bytes),
    });
    for kind in MemoryKind::ALL {
        let total = memory.other(kind);
        if total.segments > 0 {
            report.push(Finding::ExtraRamCaptured {
                memory: kind,
                segments: total.segments,
                bytes: total.bytes,
            });
        }
    }
    report.push_count(beyond, |count| Finding::SegmentBeyondData { count });
    report.push_count(file_overlaps, |count| Finding::SegmentFileOverlap { count });
    report.push_count(overflows, |count| Finding::SegmentAddressOverflow { count });
    report.push_count(size_mismatches, |count| Finding::SegmentSizeMismatch {
        count,
    });
    report.push_count(memory.overlapping_pairs.unwrap_or(0), |pairs| {
        Finding::SegmentAddressOverlap { pairs }
    });
    report.push_count(unknown, |count| Finding::UnknownSegments { count });
    report.push_count(placeholders, |count| Finding::TaskStackCorrupted { count });
    report.push_count(saturating_u32(missing), |count| {
        Finding::TaskMemoryMissing { count }
    });
}

/// Add the size of one `PT_LOAD` segment to the totals.
fn add_segment(
    memory: &mut MemorySummary,
    header: &ProgramHeader,
    role: SegmentRole,
    chip: Option<ChipId>,
    data: &[u8],
) {
    let present = data.len() as u64;
    let missing = u64::from(header.file_size).saturating_sub(present);
    memory.missing_bytes = memory.missing_bytes.saturating_add(missing);
    if role == SegmentRole::PlaceholderStack {
        memory.placeholder_bytes = memory.placeholder_bytes.saturating_add(present);
        return;
    }
    memory.captured_bytes = memory.captured_bytes.saturating_add(present);
    match role {
        SegmentRole::TaskControlBlock => {
            memory.control_block_bytes = memory.control_block_bytes.saturating_add(present);
        }
        SegmentRole::TaskStack => {
            memory.stack_bytes = memory.stack_bytes.saturating_add(present);
        }
        SegmentRole::Other | SegmentRole::PlaceholderStack => {
            if header.file_size != 0 {
                let kind = MemoryKind::classify(chip, header.address, header.file_size);
                memory.add_other(kind, present);
            }
        }
    }
}

/// Number of `PT_LOAD` pairs with common addresses, `None` if there are too many headers.
fn overlapping_pairs(core: CoreFile<'_>) -> Option<u32> {
    if core.readable_headers() > MAX_OVERLAP_SEGMENTS {
        return None;
    }
    let mut loads = core
        .program_headers()
        .filter(|header| header.kind == PT_LOAD);
    let mut pairs = 0u32;
    while let Some(first) = loads.next() {
        let overlaps = loads.clone().filter(|second| first.overlaps(second));
        pairs = pairs.saturating_add(saturating_u32(overlaps.count()));
    }
    Some(pairs)
}
