//! Bounded lookup of symbol names in `SHT_SYMTAB` and `SHT_DYNSYM` sections.

use core::fmt;

use crate::file::{ElfFile, TableStatus};
use crate::reader::{cstr_eq, Reader};
use crate::section::{SectionHeader, SectionType};

/// How far a symbol search got. Decides whether "not found" means "absent".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ScanOutcome {
    /// Every name was found, or all symbol tables, including a non-empty `SHT_SYMTAB`,
    /// were read to the end.
    Complete,
    /// The file has no symbol table with entries (stripped, or no section header table).
    NoSymbolTable,
    /// Only `SHT_DYNSYM` tables were available. They list symbols used for dynamic linking,
    /// so a name that is defined and used inside the file may be missing from them.
    DynamicOnly,
    /// A symbol table, its string table or the section header table is unreadable.
    Unreadable,
    /// The symbol budget or the section header limit stopped the search.
    BudgetExhausted,
}

impl fmt::Display for ScanOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Complete => "all symbols examined",
            Self::NoSymbolTable => "no symbol table",
            Self::DynamicOnly => "only dynamic symbols available",
            Self::Unreadable => "symbol table unreadable",
            Self::BudgetExhausted => "analysis limit reached",
        })
    }
}

/// Result of [`ElfFile::find_symbols`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SymbolSearch<const N: usize> {
    /// `found[i]` is `true` if a symbol named `names[i]` exists, defined or undefined.
    pub found: [bool; N],
    /// Symbol table entries examined, over all tables.
    pub examined: u32,
    /// How far the search got.
    pub outcome: ScanOutcome,
}

/// Bytes and stride of one symbol table plus its string table.
struct SymbolTable<'a> {
    symbols: Reader<'a>,
    strings: &'a [u8],
    entry_size: u64,
    count: u64,
}

impl<'a> SymbolTable<'a> {
    fn open(elf: &ElfFile<'a>, section: &SectionHeader) -> Option<Self> {
        let header = elf.header();
        if section.flags.compressed() || section.entsize < u64::from(header.class.symbol_size()) {
            return None;
        }
        let symbols = elf.section_data(section)?;
        let linked = elf.section(section.link)?;
        if linked.kind != SectionType::StrTab || linked.flags.compressed() {
            return None;
        }
        Some(Self {
            symbols: Reader::new(symbols, header.endian),
            strings: elf.section_data(&linked)?,
            entry_size: section.entsize,
            count: section.size.checked_div(section.entsize)?,
        })
    }

    /// `st_name` of entry `index`; it is the first field in both classes.
    fn name_offset(&self, index: u64) -> Option<u32> {
        self.symbols.u32(index.checked_mul(self.entry_size)?)
    }
}

impl ElfFile<'_> {
    /// Searches every symbol table for the exact `names`.
    ///
    /// At most `max_symbols` entries are examined in total, however many section headers
    /// point at the same bytes. Each entry costs O(sum of the lengths of `names`). The
    /// search stops as soon as every name was found.
    #[must_use]
    pub fn find_symbols<const N: usize>(
        &self,
        names: &[&[u8]; N],
        max_symbols: u32,
    ) -> SymbolSearch<N> {
        let mut search = SymbolSearch {
            found: [false; N],
            examined: 0,
            outcome: ScanOutcome::Complete,
        };
        let table = self.section_headers();
        let mut full = false;
        let mut dynamic = false;
        let mut unreadable = !matches!(table.status, TableStatus::Absent | TableStatus::Complete);

        for section in self.sections() {
            let is_full = match section.kind {
                SectionType::SymTab => true,
                SectionType::DynSym => false,
                _ => continue,
            };
            let Some(symbols) = SymbolTable::open(self, &section) else {
                unreadable = true;
                continue;
            };
            if is_full {
                // Entry 0 is the reserved undefined symbol; a table holding nothing else
                // says nothing about which names the program uses.
                full |= symbols.count > 1;
            } else {
                dynamic = true;
            }
            let mut index = 0u64;
            while index < symbols.count {
                if search.examined >= max_symbols {
                    search.outcome = ScanOutcome::BudgetExhausted;
                    return search;
                }
                let Some(name) = symbols.name_offset(index) else {
                    // Not reachable: `count` entries fit into the validated section.
                    unreadable = true;
                    break;
                };
                index = index.saturating_add(1);
                search.examined = search.examined.saturating_add(1);
                for (found, wanted) in search.found.iter_mut().zip(names.iter()) {
                    if !*found && cstr_eq(symbols.strings, name, wanted) {
                        *found = true;
                    }
                }
                if search.found.iter().all(|&found| found) {
                    return search;
                }
            }
        }

        search.outcome = if unreadable {
            ScanOutcome::Unreadable
        } else if table.is_limited() {
            ScanOutcome::BudgetExhausted
        } else if full {
            ScanOutcome::Complete
        } else if dynamic {
            ScanOutcome::DynamicOnly
        } else {
            ScanOutcome::NoSymbolTable
        };
        search
    }
}
