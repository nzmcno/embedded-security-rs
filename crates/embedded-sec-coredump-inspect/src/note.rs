//! ELF notes: task list, application hash, crashed task.
//!
//! Note names, types and layouts: ESP-IDF v6.1.1 `components/espcoredump/src/core_dump_elf.c`
//! and `src/port/{xtensa,riscv}/core_dump_port.c`; see `docs/design.md` for lines.

use core::fmt;

use crate::bytes::{saturating_u32, u32_at};
use crate::chip::Architecture;
use crate::elf::{CoreFile, PT_NOTE};

/// Most notes that are read, over all note segments together. A crafted file can point many
/// program headers at the same notes, so the limit is global.
pub const MAX_NOTES: usize = 1024;

/// Most tasks that are tracked. The ESP-IDF default limit is 64.
pub const MAX_TASKS: usize = 96;

/// `namesz`, `descsz` and `type`.
const NOTE_HEADER_LEN: usize = 12;
/// Longer names cannot match any known note.
const MAX_NAME_LEN: usize = 32;
/// Size of the hash field in the `ESP_CORE_DUMP_INFO` note.
const HASH_FIELD_LEN: usize = 66;
/// `COREDUMP_CURR_TASK_MARKER`: the current task could not be identified.
const CRASHED_TASK_MARKER: u32 = 0xDEAD_BEEF;
/// Xtensa special register number of EXCCAUSE.
const XTENSA_EXCCAUSE: u32 = 232;
/// `COREDUMP_INVALID_CAUSE_VALUE`.
const INVALID_CAUSE: u32 = 0xFFFF;

/// Notes this crate understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NoteKind {
    /// `CORE`, type 1: registers of one task.
    TaskStatus,
    /// `ESP_CORE_DUMP_INFO`, type 8266: version word and application hash.
    AppInfo,
    /// `ESP_EXTRA_INFO` (older: `EXTRA_INFO`), type 677: crashed task and exception cause.
    ExtraInfo,
    /// `ESP_PANIC_DETAILS`, type 679: text of the task watchdog or of `abort()`.
    PanicDetails,
}

impl NoteKind {
    fn identify(name: &[u8], kind: u32) -> Option<Self> {
        match (name, kind) {
            (b"CORE", 1) => Some(Self::TaskStatus),
            (b"ESP_CORE_DUMP_INFO", 8266) => Some(Self::AppInfo),
            (b"ESP_EXTRA_INFO" | b"EXTRA_INFO", 677) => Some(Self::ExtraInfo),
            (b"ESP_PANIC_DETAILS", 679) => Some(Self::PanicDetails),
            _ => None,
        }
    }

    /// Name for messages.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::TaskStatus => "task status",
            Self::AppInfo => "application info",
            Self::ExtraInfo => "extra info",
            Self::PanicDetails => "panic details",
        }
    }
}

/// A note that does not fit into its segment.
pub(crate) struct MalformedNote;

/// One note. No `Debug`: `desc` is captured memory.
pub(crate) struct Note<'a> {
    pub(crate) kind: Option<NoteKind>,
    pub(crate) desc: &'a [u8],
}

/// Iterator over the notes of one segment. Ends at the first malformed note.
struct SegmentNotes<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for SegmentNotes<'a> {
    type Item = Result<Note<'a>, MalformedNote>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        if let Some((note, rest)) = split_note(self.rest) {
            self.rest = rest;
            return Some(Ok(note));
        }
        let rest = core::mem::take(&mut self.rest);
        let is_padding = rest.len() < NOTE_HEADER_LEN && rest.iter().all(|&byte| byte == 0);
        (!is_padding).then_some(Err(MalformedNote))
    }
}

fn split_note(data: &[u8]) -> Option<(Note<'_>, &[u8])> {
    let name_len = usize::try_from(u32_at(data, 0)?).ok()?;
    let desc_len = usize::try_from(u32_at(data, 4)?).ok()?;
    let kind = u32_at(data, 8)?;
    let (name, rest) = split_padded(data.get(NOTE_HEADER_LEN..)?, name_len)?;
    let (desc, rest) = split_padded(rest, desc_len)?;
    let kind = NoteKind::identify(trim_name(name), kind);
    Some((Note { kind, desc }, rest))
}

/// Split off `len` bytes and the padding to the next multiple of 4. The padding of the last
/// field may be missing.
fn split_padded(data: &[u8], len: usize) -> Option<(&[u8], &[u8])> {
    let (field, rest) = data.split_at_checked(len)?;
    let padding = len.wrapping_neg() & 3;
    Some((field, rest.get(padding..).unwrap_or(&[])))
}

/// Name up to the first NUL. ESP-IDF v4.1 to v5.4 count the padding in `namesz` and copy it from
/// behind the string literal, so it need not be zero (v5.1 `src/core_dump_elf.c`:203-219).
fn trim_name(name: &[u8]) -> &[u8] {
    if name.len() > MAX_NAME_LEN {
        return &[];
    }
    name.split(|&byte| byte == 0).next().unwrap_or(&[])
}

/// All notes of all note segments, without the [`MAX_NOTES`] limit.
pub(crate) fn notes(core: CoreFile<'_>) -> impl Iterator<Item = Result<Note<'_>, MalformedNote>> {
    core.program_headers()
        .filter(|header| header.kind == PT_NOTE)
        .flat_map(move |header| SegmentNotes {
            rest: core.segment_data(&header),
        })
}

/// Number of notes per kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct NoteSummary {
    /// Task status notes.
    pub task_status: u32,
    /// Application info notes.
    pub app_info: u32,
    /// Extra info notes.
    pub extra_info: u32,
    /// Panic details notes.
    pub panic_details: u32,
    /// Notes with another name or type.
    pub unknown: u32,
    /// Notes that do not fit into their segment or lack the fields of their kind. The
    /// latter are also counted under their kind.
    pub malformed: u32,
}

/// Task that was running when the dump was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CrashedTask {
    /// No readable extra info note.
    NotStated,
    /// ESP-IDF could not identify the task because its data was damaged.
    Unidentified,
    /// Task handle, which is the address of its control block.
    Task {
        /// Handle.
        handle: u32,
        /// Position in the order of the task status notes, if the task is listed.
        index: Option<u32>,
    },
}

/// Leading hex digits of the SHA-256 of the application ELF file.
///
/// Identifies the build. ESP-IDF stores 9 digits by default, 8 to 64 by configuration
/// (`CONFIG_APP_RETRIEVE_LEN_ELF_SHA`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AppHash {
    digits: [u8; 64],
    len: usize,
}

impl AppHash {
    /// `text` must hold 8 to 64 hex digits.
    fn new(text: &[u8]) -> Option<Self> {
        if text.len() < 8 || !text.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let mut digits = [0; 64];
        digits.get_mut(..text.len())?.copy_from_slice(text);
        Some(Self {
            digits,
            len: text.len(),
        })
    }

    /// The digits as stored in the dump.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Only ASCII hex digits are ever stored, so neither fallback is reached.
        self.digits
            .get(..self.len)
            .and_then(|digits| core::str::from_utf8(digits).ok())
            .unwrap_or("")
    }
}

impl fmt::Display for AppHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for AppHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AppHash").field(&self.as_str()).finish()
    }
}

/// State of the hash field.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HashField {
    Missing,
    Malformed,
    Present(AppHash),
}

impl HashField {
    fn read(field: &[u8]) -> Self {
        let field = field.get(..HASH_FIELD_LEN).unwrap_or(field);
        match field.iter().position(|&byte| byte == 0) {
            Some(0) => Self::Missing,
            Some(end) => field
                .get(..end)
                .and_then(AppHash::new)
                .map_or(Self::Malformed, Self::Present),
            None if field.is_empty() => Self::Missing,
            None => Self::Malformed,
        }
    }
}

/// One listed task. Private to the crate: a stack pointer is a captured register.
#[derive(Clone, Copy)]
pub(crate) struct Task {
    pub(crate) handle: u32,
    pub(crate) stack_pointer: Option<u32>,
}

/// The first [`MAX_TASKS`] tasks in the order of their notes.
#[derive(Clone, Copy)]
pub(crate) struct TaskTable {
    entries: [Task; MAX_TASKS],
    len: usize,
    overflow: bool,
}

impl TaskTable {
    const fn new() -> Self {
        const EMPTY: Task = Task {
            handle: 0,
            stack_pointer: None,
        };
        Self {
            entries: [EMPTY; MAX_TASKS],
            len: 0,
            overflow: false,
        }
    }

    fn push(&mut self, task: Task) {
        match self.entries.get_mut(self.len) {
            Some(slot) => {
                *slot = task;
                self.len += 1;
            }
            None => self.overflow = true,
        }
    }

    pub(crate) fn as_slice(&self) -> &[Task] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    pub(crate) const fn overflowed(&self) -> bool {
        self.overflow
    }
}

/// Everything read from the notes.
pub(crate) struct NoteFacts {
    pub(crate) summary: NoteSummary,
    pub(crate) tasks: TaskTable,
    pub(crate) app_hash: HashField,
    /// Version word in the application info note.
    pub(crate) version_word: Option<u32>,
    crashed_handle: Option<u32>,
    pub(crate) exception_cause: Option<u32>,
    pub(crate) in_interrupt: Option<bool>,
    /// Length of the last panic details note.
    pub(crate) panic_reason_len: Option<u32>,
    pub(crate) limit_reached: bool,
}

impl NoteFacts {
    /// Read up to [`MAX_NOTES`] notes. The first info and extra info notes count, and like in
    /// ESP-IDF the last panic details note.
    pub(crate) fn collect(core: CoreFile<'_>) -> Self {
        let architecture = core.architecture();
        let mut facts = Self {
            summary: NoteSummary::default(),
            tasks: TaskTable::new(),
            app_hash: HashField::Missing,
            version_word: None,
            crashed_handle: None,
            exception_cause: None,
            in_interrupt: None,
            panic_reason_len: None,
            limit_reached: false,
        };
        for (index, note) in notes(core).enumerate() {
            if index == MAX_NOTES {
                facts.limit_reached = true;
                break;
            }
            // At most MAX_NOTES additions, so the counters cannot overflow.
            let well_formed = match note {
                Ok(note) => facts.add(&note, architecture),
                Err(MalformedNote) => false,
            };
            if !well_formed {
                facts.summary.malformed += 1;
            }
        }
        facts
    }

    /// `false` if the note lacks a field that its kind must have.
    fn add(&mut self, note: &Note<'_>, architecture: Option<Architecture>) -> bool {
        match note.kind {
            None => {
                self.summary.unknown += 1;
                true
            }
            Some(NoteKind::TaskStatus) => {
                self.summary.task_status += 1;
                self.add_task(note.desc, architecture)
            }
            Some(NoteKind::AppInfo) => {
                self.summary.app_info += 1;
                self.summary.app_info > 1 || self.set_app_info(note.desc)
            }
            Some(NoteKind::ExtraInfo) => {
                self.summary.extra_info += 1;
                self.summary.extra_info > 1 || self.set_extra_info(note.desc, architecture)
            }
            Some(NoteKind::PanicDetails) => {
                self.summary.panic_details += 1;
                self.panic_reason_len = Some(saturating_u32(note.desc.len()));
                true
            }
        }
    }

    fn add_task(&mut self, desc: &[u8], architecture: Option<Architecture>) -> bool {
        // `pr_pid` holds the handle. The stack pointer is a1 (Xtensa) or x2 (RISC-V).
        let Some(handle) = u32_at(desc, 24) else {
            return false;
        };
        let field = match architecture {
            Some(Architecture::Xtensa) => u32_at(desc, 332),
            Some(Architecture::RiscV) => u32_at(desc, 80),
            None => None,
        };
        // Values that say nothing about a stack: 0 for a RISC-V task that never ran and for the
        // constant frame on Xtensa, an address in the placeholder range for that on RISC-V.
        let is_placeholder = |sp: u32| {
            architecture.is_some_and(|architecture| architecture.is_placeholder(sp, sp.into()))
        };
        self.tasks.push(Task {
            handle,
            stack_pointer: field.filter(|&sp| sp != 0 && !is_placeholder(sp)),
        });
        field.is_some() || architecture.is_none()
    }

    fn set_app_info(&mut self, desc: &[u8]) -> bool {
        self.version_word = u32_at(desc, 0);
        self.app_hash = desc.get(4..).map_or(HashField::Missing, HashField::read);
        self.version_word.is_some()
    }

    fn set_extra_info(&mut self, desc: &[u8], architecture: Option<Architecture>) -> bool {
        self.crashed_handle = u32_at(desc, 0);
        match architecture {
            Some(Architecture::Xtensa) => {
                self.exception_cause = match (u32_at(desc, 4), u32_at(desc, 8)) {
                    (Some(XTENSA_EXCCAUSE), Some(cause)) if cause != INVALID_CAUSE => Some(cause),
                    _ => None,
                };
                // Absent before ESP-IDF v5.2.
                self.in_interrupt = u32_at(desc, 148).map(|flag| flag != 0);
            }
            Some(Architecture::RiscV) => {
                self.in_interrupt = u32_at(desc, 4).map(|flag| flag != 0);
            }
            None => {}
        }
        self.crashed_handle.is_some()
    }

    pub(crate) fn crashed_task(&self) -> CrashedTask {
        match self.crashed_handle {
            None => CrashedTask::NotStated,
            Some(CRASHED_TASK_MARKER) => CrashedTask::Unidentified,
            Some(handle) => CrashedTask::Task {
                handle,
                index: self
                    .tasks
                    .as_slice()
                    .iter()
                    .position(|task| task.handle == handle)
                    .map(saturating_u32),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::vec::Vec;

    /// Note with `namesz` counting one NUL, as ESP-IDF v5.5 and later write it.
    fn note(name: &[u8], kind: u32, desc: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(name.len() + 1).unwrap().to_le_bytes());
        out.extend_from_slice(&u32::try_from(desc.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(name);
        out.push(0);
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend_from_slice(desc);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    fn read(data: &[u8]) -> Vec<Option<(Option<NoteKind>, usize)>> {
        SegmentNotes { rest: data }
            .map(|item| item.ok().map(|note| (note.kind, note.desc.len())))
            .collect()
    }

    #[test]
    fn reads_consecutive_notes() {
        let mut data = note(b"ESP_PANIC_DETAILS", 679, b"abc");
        data.extend(note(b"ESP_CHIP_REV", 8266, &[0; 4]));
        assert_eq!(
            read(&data),
            [Some((Some(NoteKind::PanicDetails), 3)), Some((None, 4))]
        );
    }

    #[test]
    fn name_and_type_must_both_match() {
        assert_eq!(NoteKind::identify(b"CORE", 1), Some(NoteKind::TaskStatus));
        assert_eq!(NoteKind::identify(b"CORE", 2), None);
        assert_eq!(NoteKind::identify(b"LINUX", 1), None);
        assert_eq!(
            NoteKind::identify(b"EXTRA_INFO", 677),
            Some(NoteKind::ExtraInfo)
        );
    }

    #[test]
    fn padding_in_the_name_length_is_accepted() {
        assert_eq!(trim_name(b"CORE\0\0\0\0"), b"CORE");
        // Bytes that happened to follow the name in the flash of the device.
        assert_eq!(trim_name(b"CORE\0ESP"), b"CORE");
        assert_eq!(trim_name(b"CORE"), b"CORE");
        assert_eq!(trim_name(b"\0"), b"");
        assert_eq!(trim_name(&[0; 33]), b"");
    }

    #[test]
    fn missing_final_padding_is_accepted() {
        let mut data = note(b"ESP_PANIC_DETAILS", 679, b"abc");
        data.pop();
        assert_eq!(read(&data), [Some((Some(NoteKind::PanicDetails), 3))]);
        data.pop();
        assert_eq!(read(&data), [None]);
    }

    #[test]
    fn oversized_lengths_are_malformed() {
        for field in [0, 4] {
            let mut data = note(b"CORE", 1, &[0; 8]);
            data[field..field + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            assert_eq!(read(&data), [None]);
        }
    }

    #[test]
    fn short_zero_tail_is_padding() {
        assert!(read(&[0; 11]).is_empty());
        assert_eq!(read(&[0, 1]), [None]);
        assert_eq!(read(&[0; 12]), [Some((None, 0))]);
    }

    #[test]
    fn hash_field_variants() {
        let text = |field: &[u8]| match HashField::read(field) {
            HashField::Present(hash) => Some(std::string::String::from(hash.as_str())),
            HashField::Missing | HashField::Malformed => None,
        };
        assert_eq!(text(b"0123456789abcdef\0\0").unwrap(), "0123456789abcdef");
        assert_eq!(text(b"01234567\0").unwrap(), "01234567");
        assert!(HashField::read(b"") == HashField::Missing);
        assert!(HashField::read(b"\0abc") == HashField::Missing);
        // Too short, not hex, no NUL.
        assert!(HashField::read(b"0123456\0") == HashField::Malformed);
        assert!(HashField::read(b"0123456x\0") == HashField::Malformed);
        assert!(HashField::read(b"01234567") == HashField::Malformed);
        // 64 digits fit, 65 do not.
        let mut long = [b'a'; HASH_FIELD_LEN];
        long[64] = 0;
        assert_eq!(text(&long).unwrap().len(), 64);
        long[64] = b'a';
        long[65] = 0;
        assert!(HashField::read(&long) == HashField::Malformed);
    }

    #[test]
    fn hash_debug_shows_the_digits() {
        let hash = AppHash::new(b"01234567").unwrap();
        assert_eq!(format!("{hash:?}"), "AppHash(\"01234567\")");
        assert_eq!(format!("{hash}"), "01234567");
    }

    #[test]
    fn task_table_reports_overflow() {
        let mut table = TaskTable::new();
        let task = Task {
            handle: 1,
            stack_pointer: None,
        };
        for _ in 0..MAX_TASKS {
            table.push(task);
        }
        assert!(!table.overflowed());
        table.push(task);
        assert!(table.overflowed());
        assert_eq!(table.as_slice().len(), MAX_TASKS);
    }
}
