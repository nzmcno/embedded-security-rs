//! Typed findings, severities and a bounded collector.
//!
//! Findings carry locations, counts, type codes and key names, never item values.
//! `Debug` and the plain `Display` print key names in full; use
//! [`Finding::display`] with a [`KeyRedaction`] for exported reports.

use core::fmt;

use crate::item::{HeaderIssue, ItemLocation};
use crate::key::{KeyIssue, KeyName, KeyRedaction};

/// Ordered severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Severity {
    /// Informational; no action implied.
    Info,
    /// Unusual but unlikely to matter.
    Low,
    /// Likely misconfiguration, data loss on next mount, or a posture weakness.
    Medium,
    /// ESP-IDF would fail to mount or read data, or a secret is exposed in plaintext.
    High,
}

/// Category of a well-known sensitive key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SensitiveCategory {
    /// Wi-Fi station or soft-AP passphrase.
    WifiPassphrase,
    /// Network identifier such as an SSID (personal data / reconnaissance value).
    NetworkIdentifier,
    /// Application credential (password, token).
    Credential,
    /// Key material.
    KeyMaterial,
    /// Caller-defined sensitive data.
    Other,
}

impl SensitiveCategory {
    /// Severity used for [`Finding::SensitiveKeyPresent`].
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::WifiPassphrase | Self::Credential | Self::KeyMaterial => Severity::High,
            Self::Other => Severity::Medium,
            Self::NetworkIdentifier => Severity::Info,
        }
    }
}

impl fmt::Display for SensitiveCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WifiPassphrase => "wi-fi passphrase",
            Self::NetworkIdentifier => "network identifier",
            Self::Credential => "credential",
            Self::KeyMaterial => "key material",
            Self::Other => "sensitive data",
        })
    }
}

/// Which bound stopped the analysis early.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AnalysisLimit {
    /// `AuditPolicy::max_pages` was reached; `skipped` pages were not examined.
    PageLimit,
    /// The caller's `ItemRef` scratch was full; `skipped` items were left out of the
    /// cross-item checks (namespaces, duplicates, blobs, sensitive keys).
    ScratchFull,
}

/// An observation about a supplied NVS partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding {
    /// Page header CRC32 does not verify; ESP-IDF marks the page corrupt.
    PageHeaderCrcMismatch {
        /// Page number.
        page: u32,
    },
    /// Header CRC verifies but the state word is invalid (0) or not a defined state.
    InvalidPageState {
        /// Page number.
        page: u32,
        /// Raw state word.
        raw: u32,
    },
    /// Page state is `CORRUPT` (kept by ESP-IDF for diagnostics).
    PageMarkedCorrupt {
        /// Page number.
        page: u32,
    },
    /// Page state is `FREEING`: garbage collection was interrupted (e.g. power loss).
    PageFreeing {
        /// Page number.
        page: u32,
    },
    /// Header says uninitialized but the sector is not fully erased.
    UninitializedPageNotErased {
        /// Page number.
        page: u32,
    },
    /// Format version other than 1 (0xFF) or 2 (0xFE); ESP-IDF refuses to mount the whole
    /// partition (`ESP_ERR_NVS_NEW_VERSION_FOUND`). Reported for every page whose header
    /// CRC verifies, whatever its state, because ESP-IDF checks the version before the
    /// state; a state finding for the same page may follow.
    UnknownVersion {
        /// Page number.
        page: u32,
        /// Raw version byte.
        raw: u8,
    },
    /// Reserved header bytes are not all 0xFF (ESP-IDF ignores them).
    HeaderReservedNotErased {
        /// Page number.
        page: u32,
    },
    /// More than one page is `ACTIVE`; ESP-IDF expects at most one.
    MultipleActivePages {
        /// First active page.
        first: u32,
        /// Another active page.
        second: u32,
    },
    /// No erased (uninitialized) page is left; ESP-IDF needs one spare page and
    /// `nvs_flash_init` returns `ESP_ERR_NVS_NO_FREE_PAGES`.
    NoEmptyPage,
    /// Bitmap holds the illegal state `0b01`.
    EntryIllegalState {
        /// Entry.
        location: ItemLocation,
    },
    /// Bitmap says empty but the entry is not erased (half-written entry).
    ///
    /// Stricter than ESP-IDF v6.1.1: this crate checks all 32 bytes of every empty entry
    /// on every page it reads. ESP-IDF does so on `ACTIVE` pages only, reads just the
    /// first 4 bytes of an entry, and stops at the first entry, from the first empty one
    /// on, where those are erased. ESP-IDF may therefore mount such a page unchanged.
    EmptyEntryNotErased {
        /// Entry.
        location: ItemLocation,
    },
    /// Written entry whose header CRC32 does not verify (reported per entry only when the
    /// partition is otherwise plaintext).
    EntryCrcMismatch {
        /// Entry.
        location: ItemLocation,
    },
    /// CRC-valid header with an unknown type byte.
    EntryUnknownType {
        /// Entry.
        location: ItemLocation,
        /// Raw type byte.
        raw: u8,
    },
    /// Span or data size runs past the end of the page.
    EntrySpanOverflow {
        /// Entry.
        location: ItemLocation,
        /// Span field.
        span: u8,
    },
    /// Other header inconsistency; ESP-IDF erases the entry on load.
    EntryInconsistent {
        /// Entry.
        location: ItemLocation,
        /// Reason.
        issue: HeaderIssue,
    },
    /// Written entries claimed by an inconsistent header were withheld: they may hold
    /// the broken item's value, or real items hidden behind a crafted header. They were
    /// not decoded and take no part in any other check, so findings about missing
    /// namespaces or blob chunks may be consequences of this one. Follows the finding
    /// that describes the header's inconsistency.
    EntriesWithheld {
        /// The inconsistent header.
        location: ItemLocation,
        /// Written entries withheld after it (at most 125, on the same page).
        withheld: u8,
    },
    /// Payload CRC32 of a string/blob does not verify; ESP-IDF reads fail.
    VariableDataCrcMismatch {
        /// Entry.
        location: ItemLocation,
        /// Key name.
        key: KeyName,
    },
    /// Key field breaks ESP-IDF rules.
    KeyInvalid {
        /// Entry.
        location: ItemLocation,
        /// Reason.
        issue: KeyIssue,
    },
    /// Item uses a namespace index that no namespace-table entry defines.
    UnknownNamespaceIndex {
        /// First item seen with this index.
        location: ItemLocation,
        /// Namespace index.
        namespace: u8,
    },
    /// Same namespace, key and chunk index stored twice in active/full pages. The older
    /// copy (possibly an old secret) remains readable in flash until erased.
    DuplicateKey {
        /// Namespace index.
        namespace: u8,
        /// Key name.
        key: KeyName,
        /// Earlier copy.
        first: ItemLocation,
        /// Later copy.
        second: ItemLocation,
    },
    /// Blob data chunk with no blob index covering its chunk index (leftover data).
    OrphanBlobChunk {
        /// Chunk entry.
        location: ItemLocation,
        /// Namespace index.
        namespace: u8,
        /// Key name.
        key: KeyName,
        /// Chunk index.
        chunk_index: u8,
    },
    /// Blob index whose data chunks are not all present; the blob cannot be read.
    BlobChunksMissing {
        /// Blob index entry.
        location: ItemLocation,
        /// Namespace index.
        namespace: u8,
        /// Key name.
        key: KeyName,
        /// Chunks not found.
        missing: u16,
        /// Chunk count declared by the index.
        expected: u8,
    },
    /// All chunks present but their sizes do not add up to the index's total size.
    BlobSizeMismatch {
        /// Blob index entry.
        location: ItemLocation,
        /// Namespace index.
        namespace: u8,
        /// Key name.
        key: KeyName,
        /// Size declared by the index.
        declared: u32,
        /// Sum of chunk sizes.
        found: u32,
    },
    /// Written entries verify as plaintext: the partition is **not** NVS-encrypted.
    /// With NVS encryption every 32-byte entry is XTS-AES ciphertext and its header
    /// CRC would not verify (page headers and bitmaps stay plaintext either way).
    PlaintextEntries {
        /// Entries whose header CRC verified.
        verified: u32,
    },
    /// Valid page headers but no written entry verifies. Consistent with NVS encryption
    /// (or with corruption); entry contents were not interpreted.
    EntriesUnverifiable {
        /// Written entries that did not verify.
        unverified: u32,
    },
    /// No page header verifies although the data is not erased. Consistent with a raw
    /// dump of flash-encrypted storage, a non-NVS region, or corruption.
    NoValidPages,
    /// A well-known sensitive key is present in plaintext NVS. Presence only: the value
    /// was not read and may be empty.
    SensitiveKeyPresent {
        /// Item (blob index or head entry).
        location: ItemLocation,
        /// Namespace index.
        namespace: u8,
        /// Key name.
        key: KeyName,
        /// Category from the matching rule.
        category: SensitiveCategory,
    },
    /// The supplied `nvs_keys` partition holds key material whose CRC verifies, i.e. it
    /// is readable in plaintext in this dump (not protected by flash encryption).
    KeyPartitionPlaintext,
    /// Analysis stopped at a configured bound.
    AnalysisIncomplete {
        /// Which bound.
        limit: AnalysisLimit,
        /// Pages or items skipped.
        skipped: u32,
    },
}

impl Finding {
    /// Severity of this finding.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::HeaderReservedNotErased { .. }
            | Self::EntriesUnverifiable { .. }
            | Self::NoValidPages
            | Self::AnalysisIncomplete { .. } => Severity::Info,
            Self::PageFreeing { .. }
            | Self::NoEmptyPage
            | Self::EmptyEntryNotErased { .. }
            | Self::KeyInvalid { .. }
            | Self::DuplicateKey { .. }
            | Self::OrphanBlobChunk { .. } => Severity::Low,
            Self::PageHeaderCrcMismatch { .. }
            | Self::InvalidPageState { .. }
            | Self::PageMarkedCorrupt { .. }
            | Self::UninitializedPageNotErased { .. }
            | Self::MultipleActivePages { .. }
            | Self::EntryIllegalState { .. }
            | Self::EntryCrcMismatch { .. }
            | Self::EntryUnknownType { .. }
            | Self::EntrySpanOverflow { .. }
            | Self::EntryInconsistent { .. }
            | Self::EntriesWithheld { .. }
            | Self::UnknownNamespaceIndex { .. }
            | Self::PlaintextEntries { .. } => Severity::Medium,
            Self::UnknownVersion { .. }
            | Self::VariableDataCrcMismatch { .. }
            | Self::BlobChunksMissing { .. }
            | Self::BlobSizeMismatch { .. }
            | Self::KeyPartitionPlaintext => Severity::High,
            Self::SensitiveKeyPresent { category, .. } => category.severity(),
        }
    }

    /// `Display` adapter that renders key names under `redaction`.
    #[must_use]
    pub const fn display(&self, redaction: KeyRedaction) -> FindingDisplay<'_> {
        FindingDisplay {
            finding: self,
            redaction,
        }
    }
}

/// Returned by [`Finding::display`].
#[derive(Debug, Clone, Copy)]
pub struct FindingDisplay<'f> {
    finding: &'f Finding,
    redaction: KeyRedaction,
}

impl fmt::Display for FindingDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_finding(f, self.finding, self.redaction)
    }
}

impl fmt::Display for Finding {
    /// Same as `self.display(KeyRedaction::Full)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_finding(f, self, KeyRedaction::Full)
    }
}

fn write_finding(f: &mut fmt::Formatter<'_>, finding: &Finding, r: KeyRedaction) -> fmt::Result {
    match finding {
        Finding::PageHeaderCrcMismatch { page } => write!(f, "page {page}: header crc32 mismatch"),
        Finding::InvalidPageState { page, raw } => {
            write!(f, "page {page}: invalid page state 0x{raw:08x}")
        }
        Finding::PageMarkedCorrupt { page } => write!(f, "page {page}: marked corrupt"),
        Finding::PageFreeing { page } => {
            write!(f, "page {page}: freeing (interrupted garbage collection)")
        }
        Finding::UninitializedPageNotErased { page } => {
            write!(f, "page {page}: uninitialized header but sector not erased")
        }
        Finding::UnknownVersion { page, raw } => {
            write!(f, "page {page}: unknown format version 0x{raw:02x}")
        }
        Finding::HeaderReservedNotErased { page } => {
            write!(f, "page {page}: reserved header bytes not 0xff")
        }
        Finding::MultipleActivePages { first, second } => {
            write!(f, "pages {first} and {second} are both active")
        }
        Finding::NoEmptyPage => f.write_str("no erased spare page left"),
        Finding::EntryIllegalState { location } => {
            write!(f, "{location}: illegal entry state bits")
        }
        Finding::EmptyEntryNotErased { location } => {
            write!(f, "{location}: marked empty but not erased")
        }
        Finding::EntryCrcMismatch { location } => write!(f, "{location}: entry crc32 mismatch"),
        Finding::EntryUnknownType { location, raw } => {
            write!(f, "{location}: unknown item type 0x{raw:02x}")
        }
        Finding::EntrySpanOverflow { location, span } => {
            write!(f, "{location}: span {span} runs past the page end")
        }
        Finding::EntryInconsistent { location, issue } => write!(f, "{location}: {issue}"),
        Finding::EntriesWithheld { location, withheld } => write!(
            f,
            "{location}: {withheld} written entries after this inconsistent header withheld"
        ),
        Finding::VariableDataCrcMismatch { location, key } => {
            write!(f, "{location}: data crc32 mismatch for key {}", key.display(r))
        }
        Finding::KeyInvalid { location, issue } => write!(f, "{location}: {issue}"),
        Finding::UnknownNamespaceIndex { location, namespace } => {
            write!(f, "{location}: namespace index {namespace} is not defined")
        }
        Finding::DuplicateKey { namespace, key, first, second } => write!(
            f,
            "namespace {namespace}: key {} stored at {first} and {second}",
            key.display(r)
        ),
        Finding::OrphanBlobChunk { location, namespace, key, chunk_index } => write!(
            f,
            "{location}: namespace {namespace}: blob chunk {chunk_index} of key {} has no index",
            key.display(r)
        ),
        Finding::BlobChunksMissing { location, namespace, key, missing, expected } => write!(
            f,
            "{location}: namespace {namespace}: blob {} missing {missing} of {expected} chunks",
            key.display(r)
        ),
        Finding::BlobSizeMismatch { location, namespace, key, declared, found } => write!(
            f,
            "{location}: namespace {namespace}: blob {} declares {declared} bytes, chunks hold {found}",
            key.display(r)
        ),
        Finding::PlaintextEntries { verified } => write!(
            f,
            "{verified} entries verify as plaintext: partition is not nvs-encrypted"
        ),
        Finding::EntriesUnverifiable { unverified } => write!(
            f,
            "{unverified} written entries do not verify: consistent with nvs encryption or corruption"
        ),
        Finding::NoValidPages => f.write_str(
            "no page header verifies: consistent with flash encryption, non-nvs data or corruption",
        ),
        Finding::SensitiveKeyPresent { location, namespace, key, category } => write!(
            f,
            "{location}: namespace {namespace}: {category} key {} present in plaintext",
            key.display(r)
        ),
        Finding::KeyPartitionPlaintext => {
            f.write_str("nvs_keys partition holds plaintext key material")
        }
        Finding::AnalysisIncomplete { limit, skipped } => match limit {
            AnalysisLimit::PageLimit => write!(f, "analysis incomplete: {skipped} pages skipped"),
            AnalysisLimit::ScratchFull => {
                write!(f, "analysis incomplete: {skipped} items left out of cross checks")
            }
        },
    }
}

/// Fixed-capacity finding collector. Findings beyond `N` are counted, not stored.
#[derive(Debug, Clone)]
pub struct FindingList<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: usize,
}

impl<const N: usize> FindingList<N> {
    /// Creates an empty list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Stores `finding`; returns `false` (and counts it as dropped) when full.
    pub fn push(&mut self, finding: Finding) -> bool {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
            true
        } else {
            self.dropped = self.dropped.saturating_add(1);
            false
        }
    }

    /// Stored findings in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> {
        self.items.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when nothing is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// `true` when an equal finding is stored.
    #[must_use]
    pub fn contains(&self, finding: &Finding) -> bool {
        self.iter().any(|f| f == finding)
    }

    /// Highest stored severity.
    #[must_use]
    pub fn highest_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }
}

impl<const N: usize> Default for FindingList<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn bounded_collection() {
        let mut l = FindingList::<2>::new();
        assert!(l.push(Finding::NoEmptyPage));
        assert!(l.push(Finding::KeyPartitionPlaintext));
        assert!(!l.push(Finding::NoValidPages));
        assert_eq!((l.len(), l.dropped()), (2, 1));
        assert_eq!(l.highest_severity(), Some(Severity::High));
        assert!(l.contains(&Finding::NoEmptyPage));
        assert!(!l.contains(&Finding::NoValidPages));
    }

    #[test]
    fn zero_capacity_list_drops_everything() {
        let mut l = FindingList::<0>::new();
        assert!(!l.push(Finding::NoEmptyPage));
        assert!(l.is_empty());
        assert_eq!(l.dropped(), 1);
        assert_eq!(l.highest_severity(), None);
    }

    #[test]
    fn sensitive_severity_follows_category() {
        let key = KeyName::new("sta.pswd").unwrap();
        let mk = |category| Finding::SensitiveKeyPresent {
            location: ItemLocation::new(0, 1),
            namespace: 1,
            key,
            category,
        };
        assert_eq!(mk(SensitiveCategory::WifiPassphrase).severity(), Severity::High);
        assert_eq!(mk(SensitiveCategory::NetworkIdentifier).severity(), Severity::Info);
        assert_eq!(mk(SensitiveCategory::Other).severity(), Severity::Medium);
    }

    #[test]
    fn redacted_display_hides_key() {
        let f = Finding::SensitiveKeyPresent {
            location: ItemLocation::new(0, 1),
            namespace: 1,
            key: KeyName::new("sta.pswd").unwrap(),
            category: SensitiveCategory::WifiPassphrase,
        };
        assert_eq!(
            format!("{f}"),
            "page 0 entry 1: namespace 1: wi-fi passphrase key sta.pswd present in plaintext"
        );
        let hidden = format!("{}", f.display(KeyRedaction::Hidden));
        assert!(!hidden.contains("sta.pswd"));
        assert!(hidden.contains("<key>"));
        let len_only = format!("{}", f.display(KeyRedaction::LengthOnly));
        assert!(len_only.contains("<key: 8 bytes>"));
    }

    #[test]
    fn withheld_display_gives_header_location_and_count() {
        let f = Finding::EntriesWithheld {
            location: ItemLocation::new(0, 1),
            withheld: 2,
        };
        assert_eq!(f.severity(), Severity::Medium);
        assert_eq!(
            format!("{f}"),
            "page 0 entry 1: 2 written entries after this inconsistent header withheld"
        );
    }

    #[test]
    fn severity_order() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Medium < Severity::High);
    }
}
