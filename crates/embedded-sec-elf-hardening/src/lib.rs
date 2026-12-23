//! `embedded-sec-elf-hardening`: read-only hardening analysis of a **supplied** ELF file.
//!
//! [`parse`] reads the ELF file header and locates the program header table, the section
//! header table and the section-name string table of an ELF32/ELF64 file in either byte
//! order. [`analyze`] then reports typed findings with stable codes: segments that are
//! both writable and executable, an executable or missing `PT_GNU_STACK`, debug sections
//! and symbol tables left in the file, stack-protector symbols, overlapping segments, an
//! entry point outside executable code, and headers that point beyond the file.
//!
//! The input is treated as hostile: every offset and size is checked, every loop has an
//! explicit bound, nothing is allocated and nothing recurses. Only an undecodable ELF
//! *header* is an [`Error`]; every later defect is a [`Finding`], so damaged files can
//! still be examined.
//!
//! Findings are heuristics about file layout. The absence of a finding does not mean
//! that a binary is hardened.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_elf_hardening::{analyze, parse, Limits, Policy};
//!
//! let elf = parse(bytes, Limits::DEFAULT)?;
//! let analysis = analyze(&elf, &Policy::DEFAULT);
//! println!("{} {}", analysis.summary().class, analysis.summary().machine);
//! for finding in analysis.findings() {
//!     println!("{finding}");
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod analysis;
mod error;
mod file;
mod finding;
mod header;
mod ident;
mod reader;
mod section;
mod segment;
mod symbols;

pub use analysis::{analyze, Analysis, Environment, Policy, StackProtector, Summary};
pub use error::Error;
pub use file::{parse, ElfFile, Limits, NameTableStatus, TableInfo, TableStatus};
pub use finding::{Finding, FindingKind, HeaderTable, Severity, MAX_FINDINGS};
pub use header::{parse_header, ElfType, FileHeader, Machine};
pub use ident::{parse_ident, Class, Endian, Ident, OsAbi, EI_NIDENT, ELF_MAGIC, EV_CURRENT};
pub use reader::MAX_NAME_LEN;
pub use section::{
    SectionFlags, SectionHeader, SectionType, Sections, PN_XNUM, SHN_LORESERVE, SHN_UNDEF,
    SHN_XINDEX,
};
pub use segment::{ProgramHeader, SegmentFlags, SegmentType, Segments, PT_GNU_STACK};
pub use symbols::{ScanOutcome, SymbolSearch};
