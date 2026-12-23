//! Typed findings with stable codes.

use core::fmt;

use crate::analysis::Environment;
use crate::file::NameTableStatus;
use crate::symbols::ScanOutcome;

/// Ordered severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Severity {
    /// Informational; no action implied.
    Info,
    /// Minor weakness or disclosure.
    Low,
    /// Weakness or inconsistency that deserves a look.
    Medium,
    /// Missing core hardening, or a malformed file.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// Which header table a finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeaderTable {
    /// Program header table (segments).
    Program,
    /// Section header table.
    Section,
}

impl fmt::Display for HeaderTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Program => "program header table",
            Self::Section => "section header table",
        })
    }
}

/// What was observed.
///
/// Observations that can apply to many segments or sections are aggregated into one
/// finding holding the number of occurrences and the header-table index of the first one.
/// A hostile file therefore cannot flood the output. Iterate over
/// [`crate::ElfFile::segments`] or [`crate::ElfFile::sections`] for the full list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// `ELFH-001`: segments with both `PF_W` and `PF_X`. `PT_GNU_STACK` and `PT_NULL` are
    /// not counted.
    WritableExecutableSegments {
        /// First segment index.
        first: u32,
        /// Number of segments.
        count: u32,
    },
    /// `ELFH-002`: sections with both `SHF_WRITE` and `SHF_EXECINSTR`. Checked only when
    /// the file has no program header table (e.g. relocatable objects).
    WritableExecutableSections {
        /// First section index.
        first: u32,
        /// Number of sections.
        count: u32,
    },
    /// `ELFH-003`: `PT_GNU_STACK` requests an executable stack (`PF_X`).
    ExecutableStack {
        /// Index of the first such segment.
        index: u32,
    },
    /// `ELFH-004`: an executable or shared object has segments but no `PT_GNU_STACK`.
    MissingStackSegment,
    /// `ELFH-005`: sections named `.debug_*` or `.zdebug_*` are present.
    DebugSections {
        /// First section index.
        first: u32,
        /// Number of sections.
        count: u32,
    },
    /// `ELFH-006`: a full symbol table (`SHT_SYMTAB`) is present.
    SymbolTablePresent {
        /// First section index.
        first: u32,
        /// Number of tables.
        count: u32,
    },
    /// `ELFH-007`: stack-protector symbols are present. Evidence that some code was built
    /// with a stack protector, not that every function is protected.
    StackProtectorPresent {
        /// `__stack_chk_guard` was found.
        guard: bool,
        /// `__stack_chk_fail` was found.
        fail: bool,
    },
    /// `ELFH-008`: every symbol was examined and no stack-protector symbol exists.
    StackProtectorAbsent,
    /// `ELFH-009`: no stack-protector symbol was found, but not every symbol could be
    /// examined, so its absence is not established.
    StackProtectorUndetermined {
        /// Why the search is inconclusive.
        reason: ScanOutcome,
    },
    /// `ELFH-010`: `PT_LOAD` segments share virtual addresses.
    OverlappingSegments {
        /// Lower index of the first overlapping pair.
        first: u32,
        /// Higher index of the first overlapping pair.
        second: u32,
        /// Number of overlapping pairs (a lower bound if `ELFH-021` is also reported).
        count: u32,
    },
    /// `ELFH-011`: the entry point lies in no executable `PT_LOAD` segment.
    EntryOutsideExecutable {
        /// `e_entry`.
        entry: u64,
    },
    /// `ELFH-012`: segments whose file range runs past the end of the file.
    SegmentsBeyondFile {
        /// First segment index.
        first: u32,
        /// Number of segments.
        count: u32,
    },
    /// `ELFH-013`: sections whose file range runs past the end of the file.
    SectionsBeyondFile {
        /// First section index.
        first: u32,
        /// Number of sections.
        count: u32,
    },
    /// `ELFH-014`: `PT_LOAD` segments with `p_filesz` larger than `p_memsz`.
    FileSizeExceedsMemorySize {
        /// First segment index.
        first: u32,
        /// Number of segments.
        count: u32,
    },
    /// `ELFH-015`: a header table runs past the end of the file.
    HeaderTableBeyondFile {
        /// Affected table.
        table: HeaderTable,
        /// Entries declared.
        declared: u64,
        /// Entries that lie inside the file.
        in_file: u64,
    },
    /// `ELFH-016`: the entry size of a header table is too small for the file class.
    HeaderEntryTooSmall {
        /// Affected table.
        table: HeaderTable,
        /// Declared entry size.
        entry_size: u16,
    },
    /// `ELFH-017`: extended numbering is used but section header 0 supplies no count.
    HeaderCountUnavailable {
        /// Affected table.
        table: HeaderTable,
    },
    /// `ELFH-018`: a header table is larger than the configured [`crate::Limits`].
    HeaderCountLimited {
        /// Affected table.
        table: HeaderTable,
        /// Entries that were not examined.
        skipped: u64,
    },
    /// `ELFH-019`: the section-name string table is unusable, so debug sections cannot be
    /// recognised.
    NameTableInvalid {
        /// What is wrong with it.
        status: NameTableStatus,
    },
    /// `ELFH-020`: `EI_VERSION` or `e_version` is not `EV_CURRENT` (1).
    VersionNotCurrent {
        /// `EI_VERSION`.
        ident: u8,
        /// `e_version`.
        file: u32,
    },
    /// `ELFH-021`: the segment overlap check stopped at its budget.
    OverlapCheckIncomplete,
    /// `ELFH-022`: sections whose name cannot be read, because the file has no section-name
    /// string table or the name lies outside it. Debug sections among them are not
    /// recognised. Not raised together with `ELFH-019`, which covers every section.
    SectionNamesUnreadable {
        /// First section index.
        first: u32,
        /// Number of sections.
        count: u32,
    },
}

impl FindingKind {
    /// Stable code, `ELFH-001` to `ELFH-022`. Codes are never reused.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::WritableExecutableSegments { .. } => "ELFH-001",
            Self::WritableExecutableSections { .. } => "ELFH-002",
            Self::ExecutableStack { .. } => "ELFH-003",
            Self::MissingStackSegment => "ELFH-004",
            Self::DebugSections { .. } => "ELFH-005",
            Self::SymbolTablePresent { .. } => "ELFH-006",
            Self::StackProtectorPresent { .. } => "ELFH-007",
            Self::StackProtectorAbsent => "ELFH-008",
            Self::StackProtectorUndetermined { .. } => "ELFH-009",
            Self::OverlappingSegments { .. } => "ELFH-010",
            Self::EntryOutsideExecutable { .. } => "ELFH-011",
            Self::SegmentsBeyondFile { .. } => "ELFH-012",
            Self::SectionsBeyondFile { .. } => "ELFH-013",
            Self::FileSizeExceedsMemorySize { .. } => "ELFH-014",
            Self::HeaderTableBeyondFile { .. } => "ELFH-015",
            Self::HeaderEntryTooSmall { .. } => "ELFH-016",
            Self::HeaderCountUnavailable { .. } => "ELFH-017",
            Self::HeaderCountLimited { .. } => "ELFH-018",
            Self::NameTableInvalid { .. } => "ELFH-019",
            Self::VersionNotCurrent { .. } => "ELFH-020",
            Self::OverlapCheckIncomplete => "ELFH-021",
            Self::SectionNamesUnreadable { .. } => "ELFH-022",
        }
    }

    /// Severity in `environment`.
    ///
    /// Segment permissions and `PT_GNU_STACK` are enforced by an operating system's
    /// loader. Bare-metal firmware has none, so those findings weigh less there.
    /// [`Environment::Auto`] is treated like [`Environment::Hosted`]; resolve it first
    /// with [`Environment::resolve`].
    #[must_use]
    pub const fn severity(&self, environment: Environment) -> Severity {
        let bare_metal = matches!(environment, Environment::BareMetal);
        match self {
            Self::WritableExecutableSegments { .. } => {
                if bare_metal {
                    Severity::Low
                } else {
                    Severity::High
                }
            }
            Self::WritableExecutableSections { .. } => {
                if bare_metal {
                    Severity::Low
                } else {
                    Severity::Medium
                }
            }
            Self::ExecutableStack { .. } => {
                if bare_metal {
                    Severity::Info
                } else {
                    Severity::High
                }
            }
            Self::MissingStackSegment => {
                if bare_metal {
                    Severity::Info
                } else {
                    Severity::Medium
                }
            }
            Self::StackProtectorPresent { .. }
            | Self::StackProtectorUndetermined { .. }
            | Self::OverlapCheckIncomplete => Severity::Info,
            Self::DebugSections { .. }
            | Self::SymbolTablePresent { .. }
            | Self::StackProtectorAbsent
            | Self::HeaderCountLimited { .. }
            | Self::VersionNotCurrent { .. }
            | Self::SectionNamesUnreadable { .. } => Severity::Low,
            Self::OverlappingSegments { .. }
            | Self::EntryOutsideExecutable { .. }
            | Self::FileSizeExceedsMemorySize { .. }
            | Self::NameTableInvalid { .. } => Severity::Medium,
            Self::SegmentsBeyondFile { .. }
            | Self::SectionsBeyondFile { .. }
            | Self::HeaderTableBeyondFile { .. }
            | Self::HeaderEntryTooSmall { .. }
            | Self::HeaderCountUnavailable { .. } => Severity::High,
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WritableExecutableSegments { first, count } => {
                write!(f, "{count} segment(s) writable and executable, first is {first}")
            }
            Self::WritableExecutableSections { first, count } => {
                write!(f, "{count} section(s) writable and executable, first is {first}")
            }
            Self::ExecutableStack { index } => {
                write!(f, "segment {index} (PT_GNU_STACK) requests an executable stack")
            }
            Self::MissingStackSegment => f.write_str("no PT_GNU_STACK segment"),
            Self::DebugSections { first, count } => {
                write!(f, "{count} debug section(s) present, first is {first}")
            }
            Self::SymbolTablePresent { first, count } => {
                write!(f, "{count} full symbol table(s) present, first is section {first}")
            }
            Self::StackProtectorPresent { guard, fail } => write!(
                f,
                "stack-protector symbols present (guard: {guard}, fail handler: {fail})"
            ),
            Self::StackProtectorAbsent => f.write_str("no stack-protector symbol"),
            Self::StackProtectorUndetermined { reason } => {
                write!(f, "stack protector undetermined: {reason}")
            }
            Self::OverlappingSegments { first, second, count } => write!(
                f,
                "{count} pair(s) of loadable segments overlap, first is {first} and {second}"
            ),
            Self::EntryOutsideExecutable { entry } => {
                write!(f, "entry point 0x{entry:x} is outside every executable segment")
            }
            Self::SegmentsBeyondFile { first, count } => {
                write!(f, "{count} segment(s) beyond the end of the file, first is {first}")
            }
            Self::SectionsBeyondFile { first, count } => {
                write!(f, "{count} section(s) beyond the end of the file, first is {first}")
            }
            Self::FileSizeExceedsMemorySize { first, count } => write!(
                f,
                "{count} loadable segment(s) larger in the file than in memory, first is {first}"
            ),
            Self::HeaderTableBeyondFile { table, declared, in_file } => write!(
                f,
                "{table} runs past the end of the file ({in_file} of {declared} entries present)"
            ),
            Self::HeaderEntryTooSmall { table, entry_size } => {
                write!(f, "{table} entry size {entry_size} is too small")
            }
            Self::HeaderCountUnavailable { table } => {
                write!(f, "{table} uses extended numbering without a usable section 0")
            }
            Self::HeaderCountLimited { table, skipped } => {
                write!(f, "{table} exceeds the configured limit, {skipped} entries skipped")
            }
            Self::NameTableInvalid { status } => {
                write!(f, "section name string table unusable: {status}")
            }
            Self::VersionNotCurrent { ident, file } => {
                write!(f, "elf version is not 1 (e_ident: {ident}, header: {file})")
            }
            Self::OverlapCheckIncomplete => {
                f.write_str("segment overlap check stopped at its budget")
            }
            Self::SectionNamesUnreadable { first, count } => {
                write!(f, "{count} section(s) without a readable name, first is {first}")
            }
        }
    }
}

/// An observation together with its severity in the analysed environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// What was observed.
    pub kind: FindingKind,
    /// How much it matters in the resolved [`Environment`].
    pub severity: Severity,
}

impl Finding {
    /// Stable code; same as [`FindingKind::code`].
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [{}] {}", self.code(), self.severity, self.kind)
    }
}

/// Most findings one analysis can produce.
///
/// [`crate::analyze`] raises each kind at most once, except that the header-table kinds
/// can occur once per table. The sum is: version 1, table status 2, table limit 2, name
/// table 1, segments 8, sections 5, stack protector 1.
pub const MAX_FINDINGS: usize = 20;

/// Fixed-capacity store for the findings of one analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FindingList {
    items: [Option<Finding>; MAX_FINDINGS],
    len: usize,
}

impl FindingList {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; MAX_FINDINGS],
            len: 0,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        // `analyze` has at most MAX_FINDINGS emission sites, each reached once.
        debug_assert!(self.len < MAX_FINDINGS);
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len = self.len.saturating_add(1);
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().filter_map(Option::as_ref)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn severity_is_ordered() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
    }

    #[test]
    fn stack_findings_are_informational_on_bare_metal() {
        let missing = FindingKind::MissingStackSegment;
        assert_eq!(missing.severity(Environment::BareMetal), Severity::Info);
        assert_eq!(missing.severity(Environment::Hosted), Severity::Medium);
        let exec = FindingKind::ExecutableStack { index: 0 };
        assert_eq!(exec.severity(Environment::BareMetal), Severity::Info);
        assert_eq!(exec.severity(Environment::Hosted), Severity::High);
        let wx = FindingKind::WritableExecutableSegments { first: 0, count: 1 };
        assert_eq!(wx.severity(Environment::BareMetal), Severity::Low);
        assert_eq!(wx.severity(Environment::Hosted), Severity::High);
    }

    #[test]
    fn display_contains_code_severity_and_details() {
        let finding = Finding {
            kind: FindingKind::EntryOutsideExecutable { entry: 0x4008_0004 },
            severity: Severity::Medium,
        };
        assert_eq!(
            finding.to_string(),
            "ELFH-011 [medium] entry point 0x40080004 is outside every executable segment"
        );
        let finding = Finding {
            kind: FindingKind::StackProtectorUndetermined {
                reason: ScanOutcome::NoSymbolTable,
            },
            severity: Severity::Info,
        };
        assert_eq!(
            finding.to_string(),
            "ELFH-009 [info] stack protector undetermined: no symbol table"
        );
    }

    #[test]
    fn list_keeps_insertion_order() {
        let mut list = FindingList::new();
        assert_eq!(list.iter().count(), 0);
        for kind in [FindingKind::StackProtectorAbsent, FindingKind::MissingStackSegment] {
            list.push(Finding { kind, severity: Severity::Low });
        }
        let mut codes = list.iter().map(Finding::code);
        assert_eq!(codes.next(), Some("ELFH-008"));
        assert_eq!(codes.next(), Some("ELFH-004"));
        assert_eq!(codes.next(), None);
    }
}
