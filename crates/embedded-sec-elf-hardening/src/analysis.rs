//! Hardening checks over a parsed [`ElfFile`].

use core::fmt;

use crate::file::{ElfFile, NameTableStatus, TableInfo, TableStatus};
use crate::finding::{Finding, FindingKind, FindingList, HeaderTable, Severity};
use crate::header::{ElfType, Machine};
use crate::ident::{Class, Endian, EV_CURRENT};
use crate::reader::fits;
use crate::section::SectionType;
use crate::segment::SegmentType;
use crate::symbols::ScanOutcome;

/// Names of the stack-protector symbols: the canary and the failure handler.
const STACK_PROTECTOR_SYMBOLS: [&[u8]; 2] =
    [b"__stack_chk_guard" as &[u8], b"__stack_chk_fail" as &[u8]];

/// Where the binary runs. Selects severities, never which checks are made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Environment {
    /// Bare metal for `EM_XTENSA` and `EM_RISCV`, hosted for every other machine.
    Auto,
    /// A loader enforces segment permissions (e.g. Linux). Choose this explicitly for
    /// RISC-V Linux binaries.
    Hosted,
    /// Firmware without such a loader (e.g. ESP-IDF).
    BareMetal,
}

impl Environment {
    /// Replaces [`Environment::Auto`] by the default for `machine`.
    #[must_use]
    pub const fn resolve(self, machine: Machine) -> Self {
        match self {
            Self::Auto => match machine {
                Machine::Xtensa | Machine::RiscV => Self::BareMetal,
                _ => Self::Hosted,
            },
            chosen => chosen,
        }
    }
}

impl fmt::Display for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Auto => "auto",
            Self::Hosted => "hosted",
            Self::BareMetal => "bare metal",
        })
    }
}

/// Caller-supplied analysis settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Policy {
    /// Execution environment used for severities.
    pub environment: Environment,
    /// Most symbol table entries examined for stack-protector symbols.
    pub max_symbols: u32,
    /// Most program headers visited by the inner loop of the segment overlap check.
    pub max_overlap_steps: u32,
}

impl Policy {
    /// [`Environment::Auto`], 262 144 symbols, 65 536 overlap steps.
    ///
    /// 65 536 steps cover every pair of up to 362 program headers.
    pub const DEFAULT: Self = Self {
        environment: Environment::Auto,
        max_symbols: 262_144,
        max_overlap_steps: 65_536,
    };

    /// Replaces the environment.
    #[must_use]
    pub const fn with_environment(mut self, environment: Environment) -> Self {
        self.environment = environment;
        self
    }

    /// Replaces the symbol budget.
    #[must_use]
    pub const fn with_max_symbols(mut self, max: u32) -> Self {
        self.max_symbols = max;
        self
    }

    /// Replaces the overlap-check budget.
    #[must_use]
    pub const fn with_max_overlap_steps(mut self, max: u32) -> Self {
        self.max_overlap_steps = max;
        self
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Stack-protector evidence from symbol names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StackProtector {
    /// At least one stack-protector symbol exists.
    Present {
        /// `__stack_chk_guard` was found.
        guard: bool,
        /// `__stack_chk_fail` was found.
        fail: bool,
    },
    /// Every symbol was examined and none is a stack-protector symbol.
    Absent,
    /// None was found, but not every symbol could be examined.
    Undetermined(ScanOutcome),
}

/// Typed overview of an analysed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Summary {
    /// File class.
    pub class: Class,
    /// Byte order.
    pub endian: Endian,
    /// Target architecture.
    pub machine: Machine,
    /// Object file type.
    pub elf_type: ElfType,
    /// Entry point address; 0 means none.
    pub entry: u64,
    /// Environment the severities refer to; never [`Environment::Auto`].
    pub environment: Environment,
    /// Program header table.
    pub program_headers: TableInfo,
    /// Section header table.
    pub section_headers: TableInfo,
    /// Section-name string table.
    pub section_names: NameTableStatus,
    /// `PT_LOAD` segments visited.
    pub load_segments: u32,
    /// `PT_LOAD` segments visited that have `PF_X`.
    pub executable_segments: u32,
    /// Whether a `PT_GNU_STACK` segment has `PF_X`; `None` if no such segment was visited.
    pub executable_stack: Option<bool>,
    /// `.debug_*`/`.zdebug_*` sections visited; `None` if any section name cannot be read.
    pub debug_sections: Option<u32>,
    /// `SHT_SYMTAB` sections visited.
    pub symbol_tables: u32,
    /// Symbol table entries examined for stack-protector symbols.
    pub symbols_examined: u32,
    /// Stack-protector evidence.
    pub stack_protector: StackProtector,
}

/// Result of [`analyze`]: a [`Summary`] and up to [`crate::MAX_FINDINGS`] findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Analysis {
    summary: Summary,
    findings: FindingList,
}

impl Analysis {
    /// Typed overview of the file.
    #[must_use]
    pub const fn summary(&self) -> &Summary {
        &self.summary
    }

    /// All findings. The order is deterministic but not part of the API.
    pub fn findings(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.findings.iter()
    }

    /// First finding with the given stable code, e.g. `"ELFH-001"`.
    #[must_use]
    pub fn finding(&self, code: &str) -> Option<&Finding> {
        self.findings.iter().find(|f| f.code() == code)
    }

    /// Highest severity, or `None` without findings.
    #[must_use]
    pub fn highest_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}

/// Runs every check on `elf`.
///
/// Work is bounded by the usable header counts (see [`crate::Limits`]),
/// [`Policy::max_symbols`] and [`Policy::max_overlap_steps`].
#[must_use]
pub fn analyze(elf: &ElfFile<'_>, policy: &Policy) -> Analysis {
    let header = elf.header();
    let environment = policy.environment.resolve(header.machine);
    let mut out = Collector {
        environment,
        findings: FindingList::new(),
    };

    if u32::from(header.ident_version) != EV_CURRENT || header.version != EV_CURRENT {
        out.push(FindingKind::VersionNotCurrent {
            ident: header.ident_version,
            file: header.version,
        });
    }
    check_table(elf.program_headers(), HeaderTable::Program, &mut out);
    check_table(elf.section_headers(), HeaderTable::Section, &mut out);
    if !matches!(
        elf.section_names(),
        NameTableStatus::Absent | NameTableStatus::Valid
    ) {
        out.push(FindingKind::NameTableInvalid {
            status: elf.section_names(),
        });
    }

    let segments = check_segments(elf, &mut out);
    check_overlap(elf, policy.max_overlap_steps, &mut out);
    let sections = check_sections(elf, &mut out);
    let (stack_protector, symbols_examined) =
        check_stack_protector(elf, policy.max_symbols, &mut out);

    Analysis {
        summary: Summary {
            class: header.class,
            endian: header.endian,
            machine: header.machine,
            elf_type: header.elf_type,
            entry: header.entry,
            environment,
            program_headers: *elf.program_headers(),
            section_headers: *elf.section_headers(),
            section_names: elf.section_names(),
            load_segments: segments.load,
            executable_segments: segments.executable,
            executable_stack: segments.executable_stack,
            debug_sections: sections.debug,
            symbol_tables: sections.symbol_tables,
            symbols_examined,
            stack_protector,
        },
        findings: out.findings,
    }
}

/// Attaches severities and stores findings.
struct Collector {
    environment: Environment,
    findings: FindingList,
}

impl Collector {
    fn push(&mut self, kind: FindingKind) {
        self.findings.push(Finding {
            kind,
            severity: kind.severity(self.environment),
        });
    }

    /// Raises `kind(first, count)` if `tally` counted anything.
    fn push_tally(&mut self, tally: Tally, kind: impl FnOnce(u32, u32) -> FindingKind) {
        if tally.count > 0 {
            self.push(kind(tally.first, tally.count));
        }
    }
}

/// Number of occurrences and header index of the first one.
#[derive(Clone, Copy, Default)]
struct Tally {
    first: u32,
    count: u32,
}

impl Tally {
    fn add(&mut self, index: u32) {
        if self.count == 0 {
            self.first = index;
        }
        self.count = self.count.saturating_add(1);
    }
}

fn check_table(info: &TableInfo, table: HeaderTable, out: &mut Collector) {
    match info.status {
        TableStatus::Absent | TableStatus::Complete => {}
        TableStatus::BeyondFile => out.push(FindingKind::HeaderTableBeyondFile {
            table,
            declared: info.declared,
            in_file: info.in_file,
        }),
        TableStatus::EntryTooSmall => out.push(FindingKind::HeaderEntryTooSmall {
            table,
            entry_size: info.entry_size,
        }),
        TableStatus::CountUnavailable => out.push(FindingKind::HeaderCountUnavailable { table }),
    }
    if info.is_limited() {
        out.push(FindingKind::HeaderCountLimited {
            table,
            skipped: info.in_file.saturating_sub(u64::from(info.usable)),
        });
    }
}

struct SegmentFacts {
    load: u32,
    executable: u32,
    executable_stack: Option<bool>,
}

fn check_segments(elf: &ElfFile<'_>, out: &mut Collector) -> SegmentFacts {
    let header = elf.header();
    let mut facts = SegmentFacts {
        load: 0,
        executable: 0,
        executable_stack: None,
    };
    let mut writable_executable = Tally::default();
    let mut executable_stack = Tally::default();
    let mut beyond_file = Tally::default();
    let mut oversized = Tally::default();
    let mut entry_covered = false;

    for segment in elf.segments() {
        match segment.kind {
            // The other members of a PT_NULL entry are undefined.
            SegmentType::Null => continue,
            // Only the flags of PT_GNU_STACK carry meaning.
            SegmentType::GnuStack => {
                if segment.flags.executable() {
                    executable_stack.add(segment.index);
                }
                facts.executable_stack = Some(executable_stack.count > 0);
                continue;
            }
            _ => {}
        }
        if segment.flags.writable() && segment.flags.executable() {
            writable_executable.add(segment.index);
        }
        if segment.filesz != 0 && !fits(segment.offset, segment.filesz, elf.file_len()) {
            beyond_file.add(segment.index);
        }
        if segment.kind == SegmentType::Load {
            facts.load = facts.load.saturating_add(1);
            if segment.filesz > segment.memsz {
                oversized.add(segment.index);
            }
            if segment.flags.executable() {
                facts.executable = facts.executable.saturating_add(1);
                entry_covered |= segment.contains_vaddr(header.entry);
            }
        }
    }

    out.push_tally(writable_executable, |first, count| {
        FindingKind::WritableExecutableSegments { first, count }
    });
    out.push_tally(executable_stack, |index, _| FindingKind::ExecutableStack { index });
    out.push_tally(beyond_file, |first, count| FindingKind::SegmentsBeyondFile { first, count });
    out.push_tally(oversized, |first, count| FindingKind::FileSizeExceedsMemorySize {
        first,
        count,
    });

    // "Missing" and "outside every segment" are only true statements about a loadable file
    // whose whole program header table was visited, or which has none.
    let loadable = matches!(header.elf_type, ElfType::Executable | ElfType::SharedObject);
    let table = elf.program_headers();
    if loadable && table.is_fully_visited() && facts.executable_stack.is_none() {
        out.push(FindingKind::MissingStackSegment);
    }
    // e_entry is 0 when the file has no entry point, as in most shared libraries.
    let all_seen = table.is_fully_visited() || table.status == TableStatus::Absent;
    if loadable && all_seen && header.entry != 0 && !entry_covered {
        out.push(FindingKind::EntryOutsideExecutable { entry: header.entry });
    }
    facts
}

/// Pairwise check of `PT_LOAD` address ranges.
///
/// `max_steps` counts every program header visited by the inner loop, whatever its type,
/// so entries of other types cannot be used to add unaccounted work.
fn check_overlap(elf: &ElfFile<'_>, max_steps: u32, out: &mut Collector) {
    let mut steps = 0u32;
    let mut pairs = 0u32;
    let mut first_pair = None;
    let mut complete = true;

    let mut outer = elf.segments();
    'outer: while let Some(a) = outer.next() {
        if a.kind != SegmentType::Load || a.memsz == 0 {
            continue;
        }
        // The clone continues after `a`, so every pair is visited once.
        for b in outer.clone() {
            if steps >= max_steps {
                complete = false;
                break 'outer;
            }
            steps = steps.saturating_add(1);
            if b.kind == SegmentType::Load && a.overlaps_vaddr(&b) {
                pairs = pairs.saturating_add(1);
                if first_pair.is_none() {
                    first_pair = Some((a.index, b.index));
                }
            }
        }
    }

    if let Some((first, second)) = first_pair {
        out.push(FindingKind::OverlappingSegments {
            first,
            second,
            count: pairs,
        });
    }
    if !complete {
        out.push(FindingKind::OverlapCheckIncomplete);
    }
}

struct SectionFacts {
    debug: Option<u32>,
    symbol_tables: u32,
}

fn check_sections(elf: &ElfFile<'_>, out: &mut Collector) -> SectionFacts {
    let no_segments = elf.program_headers().status == TableStatus::Absent;
    let mut writable_executable = Tally::default();
    let mut beyond_file = Tally::default();
    let mut debug = Tally::default();
    let mut unreadable_names = Tally::default();
    let mut symbol_tables = Tally::default();

    for section in elf.sections() {
        if section.kind == SectionType::Null {
            continue;
        }
        if no_segments && section.flags.writable() && section.flags.executable() {
            writable_executable.add(section.index);
        }
        if section.occupies_file()
            && section.size != 0
            && !fits(section.offset, section.size, elf.file_len())
        {
            beyond_file.add(section.index);
        }
        if section.kind == SectionType::SymTab {
            symbol_tables.add(section.index);
        }
        match (
            elf.section_name_starts_with(&section, b".debug_"),
            elf.section_name_starts_with(&section, b".zdebug_"),
        ) {
            (Some(true), _) | (_, Some(true)) => debug.add(section.index),
            (Some(false), Some(false)) => {}
            _ => unreadable_names.add(section.index),
        }
    }

    out.push_tally(writable_executable, |first, count| {
        FindingKind::WritableExecutableSections { first, count }
    });
    out.push_tally(beyond_file, |first, count| FindingKind::SectionsBeyondFile { first, count });
    out.push_tally(debug, |first, count| FindingKind::DebugSections { first, count });
    out.push_tally(symbol_tables, |first, count| FindingKind::SymbolTablePresent {
        first,
        count,
    });

    // An invalid name table is ELFH-019; do not report its consequence as well.
    if matches!(
        elf.section_names(),
        NameTableStatus::Absent | NameTableStatus::Valid
    ) {
        out.push_tally(unreadable_names, |first, count| {
            FindingKind::SectionNamesUnreadable { first, count }
        });
    }

    let names_known = unreadable_names.count == 0
        && (elf.section_names() == NameTableStatus::Valid
            || elf.section_headers().status == TableStatus::Absent);
    SectionFacts {
        debug: names_known.then_some(debug.count),
        symbol_tables: symbol_tables.count,
    }
}

fn check_stack_protector(
    elf: &ElfFile<'_>,
    max_symbols: u32,
    out: &mut Collector,
) -> (StackProtector, u32) {
    let search = elf.find_symbols(&STACK_PROTECTOR_SYMBOLS, max_symbols);
    let [guard, fail] = search.found;
    let state = if guard || fail {
        out.push(FindingKind::StackProtectorPresent { guard, fail });
        StackProtector::Present { guard, fail }
    } else if search.outcome == ScanOutcome::Complete {
        out.push(FindingKind::StackProtectorAbsent);
        StackProtector::Absent
    } else {
        out.push(FindingKind::StackProtectorUndetermined {
            reason: search.outcome,
        });
        StackProtector::Undetermined(search.outcome)
    };
    (state, search.examined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_environment_follows_the_machine() {
        let auto = Environment::Auto;
        assert_eq!(auto.resolve(Machine::Xtensa), Environment::BareMetal);
        assert_eq!(auto.resolve(Machine::RiscV), Environment::BareMetal);
        assert_eq!(auto.resolve(Machine::X86_64), Environment::Hosted);
        assert_eq!(auto.resolve(Machine::Unknown(9999)), Environment::Hosted);
        assert_eq!(Environment::Hosted.resolve(Machine::RiscV), Environment::Hosted);
        assert_eq!(Environment::BareMetal.resolve(Machine::X86_64), Environment::BareMetal);
    }

    #[test]
    fn policy_builders() {
        let policy = Policy::DEFAULT
            .with_environment(Environment::Hosted)
            .with_max_symbols(1)
            .with_max_overlap_steps(2);
        assert_eq!(policy.environment, Environment::Hosted);
        assert_eq!((policy.max_symbols, policy.max_overlap_steps), (1, 2));
        assert_eq!(Policy::default(), Policy::DEFAULT);
    }

    #[test]
    fn tally_keeps_the_first_index() {
        let mut tally = Tally::default();
        tally.add(4);
        tally.add(2);
        assert_eq!((tally.first, tally.count), (4, 2));
    }
}
