//! Posture and integrity assessment of a supplied partition.
//!
//! [`assess`] makes one pass over the pages (page, entry and item findings), classifies
//! the encryption posture, optionally re-walks pages to report per-entry CRC failures
//! of a plaintext partition, and then runs cross-item checks (namespaces, duplicates,
//! blob accounting, sensitive keys) over the items recorded in caller scratch.

use crate::bytes::{array_at, bump, u16_le_at, u32_le_at};
use crate::finding::{AnalysisLimit, Finding, SensitiveCategory, Severity};
use crate::item::{HeaderIssue, Item, ItemLocation, ItemType, ValueShape};
use crate::key::{KeyName, KEY_FIELD_LEN};
use crate::page::{EntryRecord, FormatVersion, Page, PageHeader, PageState};
use crate::partition::Partition;

/// Namespace used by the ESP-IDF Wi-Fi driver for its persistent configuration.
pub const WIFI_NAMESPACE: &str = "nvs.net80211";

/// A namespace/key pair considered sensitive when present in plaintext NVS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SensitiveKeyRule<'r> {
    /// Namespace name (up to 15 characters).
    pub namespace: &'r str,
    /// Key name (up to 15 characters).
    pub key: &'r str,
    /// Category, which determines the finding severity.
    pub category: SensitiveCategory,
}

impl<'r> SensitiveKeyRule<'r> {
    /// Creates a rule.
    #[must_use]
    pub const fn new(namespace: &'r str, key: &'r str, category: SensitiveCategory) -> Self {
        Self {
            namespace,
            key,
            category,
        }
    }
}

/// Built-in rules: Wi-Fi driver keys in namespace `nvs.net80211`.
///
/// Key names verified against the ESP-IDF v6.1.1 test fixture
/// `components/esp_wifi/test_apps/wifi_nvs_config/nvs_data.csv` (2026-12-19), which
/// provisions `sta.ssid`, `sta.pswd`, `ap.ssid`, `ap.passwd` and `ap.authmode` in that
/// namespace. Other driver keys are not listed because they were not verified.
pub const BUILTIN_SENSITIVE_KEYS: &[SensitiveKeyRule<'static>] = &[
    SensitiveKeyRule::new(WIFI_NAMESPACE, "sta.pswd", SensitiveCategory::WifiPassphrase),
    SensitiveKeyRule::new(WIFI_NAMESPACE, "ap.passwd", SensitiveCategory::WifiPassphrase),
    SensitiveKeyRule::new(WIFI_NAMESPACE, "sta.ssid", SensitiveCategory::NetworkIdentifier),
    SensitiveKeyRule::new(WIFI_NAMESPACE, "ap.ssid", SensitiveCategory::NetworkIdentifier),
];

/// Caller configuration for [`assess`].
#[derive(Debug, Clone, Copy)]
pub struct AuditPolicy<'r> {
    extra_rules: &'r [SensitiveKeyRule<'r>],
    builtin_rules: bool,
    max_pages: usize,
}

impl<'r> AuditPolicy<'r> {
    /// Default page bound: 64 pages = 256 KiB.
    pub const DEFAULT_MAX_PAGES: usize = 64;

    /// Built-in sensitive-key rules on, no extra rules, [`DEFAULT_MAX_PAGES`](Self::DEFAULT_MAX_PAGES).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            extra_rules: &[],
            builtin_rules: true,
            max_pages: Self::DEFAULT_MAX_PAGES,
        }
    }

    /// Adds caller-defined sensitive-key rules (checked after the built-in ones).
    #[must_use]
    pub const fn with_sensitive_keys(self, rules: &'r [SensitiveKeyRule<'r>]) -> Self {
        let mut policy = self;
        policy.extra_rules = rules;
        policy
    }

    /// Enables or disables [`BUILTIN_SENSITIVE_KEYS`].
    #[must_use]
    pub const fn with_builtin_sensitive_keys(self, enabled: bool) -> Self {
        let mut policy = self;
        policy.builtin_rules = enabled;
        policy
    }

    /// Sets the maximum number of pages examined (work bound).
    #[must_use]
    pub const fn with_max_pages(self, max_pages: usize) -> Self {
        let mut policy = self;
        policy.max_pages = max_pages;
        policy
    }

    /// Maximum number of pages examined.
    #[must_use]
    pub const fn max_pages(&self) -> usize {
        self.max_pages
    }
}

impl Default for AuditPolicy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Caller-provided scratch slot: a reference to one consistent item for the cross-item
/// checks (about 8 bytes; estimate). Allocate e.g. `[ItemRef::EMPTY; 512]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ItemRef {
    page: u32,
    entry: u8,
    freeing: bool,
}

impl ItemRef {
    /// An unused slot.
    pub const EMPTY: Self = Self {
        page: u32::MAX,
        entry: u8::MAX,
        freeing: false,
    };

    /// Location of the referenced item.
    #[must_use]
    pub const fn location(&self) -> ItemLocation {
        ItemLocation::new(self.page, self.entry)
    }
}

impl Default for ItemRef {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// Encryption posture inferred from which structures verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EncryptionPosture {
    /// Every examined page is erased; nothing to assess.
    Erased,
    /// No page header verifies although data is present (flash-encrypted raw dump,
    /// non-NVS data or corruption).
    NoValidPages,
    /// Valid pages but no written entries.
    NoWrittenEntries,
    /// At least one written entry verifies: entries are stored in plaintext.
    Plaintext {
        /// Entries whose header CRC verified.
        verified: u32,
    },
    /// Valid headers, written entries, none verifies: consistent with NVS encryption.
    EntriesUnverifiable {
        /// Written entries that did not verify.
        unverified: u32,
    },
}

/// Counters returned by [`assess`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AuditReport {
    /// Pages examined.
    pub pages_examined: u32,
    /// Pages beyond `max_pages`, not examined.
    pub pages_skipped: u32,
    /// Erased, uninitialized pages.
    pub uninitialized_pages: u32,
    /// Pages whose entries were read (valid header, active/full/freeing, known version).
    pub item_pages: u32,
    /// Pages rejected (CRC, state, version, uninitialized but not erased).
    pub invalid_pages: u32,
    /// Written entries whose header CRC verified.
    pub items: u32,
    /// Items recorded in scratch for cross-item checks.
    pub recorded_items: u32,
    /// Written entries whose header CRC did not verify.
    pub unverified_entries: u32,
    /// Written entries withheld because an inconsistent header claims them; each such
    /// header with withheld entries has an [`Finding::EntriesWithheld`] finding.
    pub withheld_entries: u32,
    /// Entries marked erased.
    pub erased_entries: u32,
    /// Entries marked empty.
    pub empty_entries: u32,
    /// Inferred encryption posture.
    pub posture: EncryptionPosture,
    /// Findings delivered to the sink.
    pub findings: u32,
    /// Highest severity delivered.
    pub highest_severity: Option<Severity>,
}

impl AuditReport {
    const fn empty() -> Self {
        Self {
            pages_examined: 0,
            pages_skipped: 0,
            uninitialized_pages: 0,
            item_pages: 0,
            invalid_pages: 0,
            items: 0,
            recorded_items: 0,
            unverified_entries: 0,
            withheld_entries: 0,
            erased_entries: 0,
            empty_entries: 0,
            posture: EncryptionPosture::Erased,
            findings: 0,
            highest_severity: None,
        }
    }
}

struct Emitter<F> {
    sink: F,
    count: u32,
    highest: Option<Severity>,
}

impl<F: FnMut(Finding)> Emitter<F> {
    fn emit(&mut self, finding: Finding) {
        bump(&mut self.count);
        let severity = finding.severity();
        self.highest = Some(match self.highest {
            Some(h) if h >= severity => h,
            _ => severity,
        });
        (self.sink)(finding);
    }
}

/// Assesses a partition and delivers findings to `sink` in a deterministic order.
///
/// - Examines at most `policy.max_pages()` pages.
/// - Records consistent items in `scratch` for cross-item checks; items that do not fit
///   produce one [`Finding::AnalysisIncomplete`]. Cross checks are O(n^2) in the number
///   `n` of recorded items, with an extra factor of up to 255 (declared chunk count) for
///   each blob index and of the rule count for sensitive-key matching; `n` is bounded by
///   `scratch.len()`.
/// - Never reads item values. The only value decoded is the u8 namespace index of
///   namespace-table entries.
pub fn assess<F: FnMut(Finding)>(
    partition: &Partition<'_>,
    policy: &AuditPolicy<'_>,
    scratch: &mut [ItemRef],
    sink: F,
) -> AuditReport {
    let mut out = Emitter {
        sink,
        count: 0,
        highest: None,
    };
    let mut report = AuditReport::empty();
    let total = partition.page_count();
    let examined = total.min(policy.max_pages);
    report.pages_examined = u32::try_from(examined).unwrap_or(u32::MAX);
    report.pages_skipped = u32::try_from(total.saturating_sub(examined)).unwrap_or(u32::MAX);

    let mut recorded: usize = 0;
    let mut unrecorded: u32 = 0;
    let mut first_active: Option<u32> = None;

    for page in partition.pages().take(examined) {
        let header = page.header();
        if !page_findings(&page, &header, &mut first_active, &mut report, &mut out) {
            continue;
        }
        bump(&mut report.item_pages);
        let freeing = header.state == PageState::Freeing;
        let mut entries = page.entries();
        while let Some(record) = entries.next() {
            match record {
                EntryRecord::Empty { location } => {
                    bump(&mut report.empty_entries);
                    if !page.entry_is_erased(usize::from(location.entry)) {
                        out.emit(Finding::EmptyEntryNotErased { location });
                    }
                }
                EntryRecord::Erased { .. } => bump(&mut report.erased_entries),
                EntryRecord::Illegal { location } => {
                    out.emit(Finding::EntryIllegalState { location });
                }
                EntryRecord::Unverified { .. } => bump(&mut report.unverified_entries),
                EntryRecord::Withheld { .. } => bump(&mut report.withheld_entries),
                EntryRecord::Item(item) => {
                    bump(&mut report.items);
                    item_findings(&item, &mut out);
                    let location = item.location();
                    if !item.is_consistent() {
                        let withheld = entries.withheld_ahead();
                        if withheld > 0 {
                            out.emit(Finding::EntriesWithheld { location, withheld });
                        }
                    } else if let Some(slot) = scratch.get_mut(recorded) {
                        *slot = ItemRef {
                            page: location.page,
                            entry: location.entry,
                            freeing,
                        };
                        recorded = recorded.saturating_add(1);
                    } else {
                        bump(&mut unrecorded);
                    }
                }
            }
        }
    }

    let posture = if report.item_pages == 0 {
        if report.invalid_pages == 0 {
            EncryptionPosture::Erased
        } else {
            EncryptionPosture::NoValidPages
        }
    } else if report.items > 0 {
        EncryptionPosture::Plaintext {
            verified: report.items,
        }
    } else if report.unverified_entries > 0 {
        EncryptionPosture::EntriesUnverifiable {
            unverified: report.unverified_entries,
        }
    } else {
        EncryptionPosture::NoWrittenEntries
    };
    report.posture = posture;
    match posture {
        EncryptionPosture::Plaintext { verified } => {
            out.emit(Finding::PlaintextEntries { verified });
        }
        EncryptionPosture::EntriesUnverifiable { unverified } => {
            out.emit(Finding::EntriesUnverifiable { unverified });
        }
        EncryptionPosture::NoValidPages => out.emit(Finding::NoValidPages),
        EncryptionPosture::Erased | EncryptionPosture::NoWrittenEntries => {}
    }

    // Per-entry CRC failures are only meaningful when the partition is plaintext; on an
    // encrypted partition every entry would fail and the summary finding says so.
    if matches!(posture, EncryptionPosture::Plaintext { .. }) && report.unverified_entries > 0 {
        for page in partition.pages().take(examined) {
            if !page.holds_items() {
                continue;
            }
            for record in page.entries() {
                if let EntryRecord::Unverified { location } = record {
                    out.emit(Finding::EntryCrcMismatch { location });
                }
            }
        }
    }

    if report.item_pages > 0 && report.uninitialized_pages == 0 && examined == total {
        out.emit(Finding::NoEmptyPage);
    }
    if report.pages_skipped > 0 {
        out.emit(Finding::AnalysisIncomplete {
            limit: AnalysisLimit::PageLimit,
            skipped: report.pages_skipped,
        });
    }
    if unrecorded > 0 {
        out.emit(Finding::AnalysisIncomplete {
            limit: AnalysisLimit::ScratchFull,
            skipped: unrecorded,
        });
    }

    let refs: &[ItemRef] = scratch.get(..recorded).unwrap_or(&[]);
    report.recorded_items = u32::try_from(refs.len()).unwrap_or(u32::MAX);
    cross_checks(partition, policy, refs, &mut out);

    report.findings = out.count;
    report.highest_severity = out.highest;
    report
}

/// Emits page-level findings; returns `true` when the page's entries should be read.
/// The acceptance rule equals [`Page::holds_items`].
fn page_findings<F: FnMut(Finding)>(
    page: &Page<'_>,
    header: &PageHeader,
    first_active: &mut Option<u32>,
    report: &mut AuditReport,
    out: &mut Emitter<F>,
) -> bool {
    let index = page.index();
    if header.state == PageState::Uninitialized {
        // ESP-IDF does not check the CRC here; it requires the whole sector to be erased.
        if page.is_erased() {
            bump(&mut report.uninitialized_pages);
        } else {
            bump(&mut report.invalid_pages);
            out.emit(Finding::UninitializedPageNotErased { page: index });
        }
        return false;
    }
    if !header.crc_ok() {
        bump(&mut report.invalid_pages);
        out.emit(Finding::PageHeaderCrcMismatch { page: index });
        return false;
    }
    // ESP-IDF `Page::load` checks the version before the state (nvs_page.cpp, v6.1.1,
    // lines 70-77 vs. 79-92), so a newer version blocks the mount in any page state.
    let version_known = match header.version {
        FormatVersion::Unknown(raw) => {
            out.emit(Finding::UnknownVersion { page: index, raw });
            false
        }
        FormatVersion::V1 | FormatVersion::V2 => true,
    };
    match header.state {
        PageState::Corrupt => {
            bump(&mut report.invalid_pages);
            out.emit(Finding::PageMarkedCorrupt { page: index });
            return false;
        }
        PageState::Invalid | PageState::Unknown(_) => {
            bump(&mut report.invalid_pages);
            out.emit(Finding::InvalidPageState {
                page: index,
                raw: header.state.to_raw(),
            });
            return false;
        }
        PageState::Freeing => out.emit(Finding::PageFreeing { page: index }),
        PageState::Active => match *first_active {
            Some(first) => out.emit(Finding::MultipleActivePages {
                first,
                second: index,
            }),
            None => *first_active = Some(index),
        },
        PageState::Full | PageState::Uninitialized => {}
    }
    if !version_known {
        bump(&mut report.invalid_pages);
        return false;
    }
    if !header.reserved_erased {
        out.emit(Finding::HeaderReservedNotErased { page: index });
    }
    true
}

fn item_findings<F: FnMut(Finding)>(item: &Item, out: &mut Emitter<F>) {
    let location = item.location();
    if let Some(issue) = item.issue() {
        let finding = match issue {
            HeaderIssue::UnknownType => Finding::EntryUnknownType {
                location,
                raw: item.item_type().to_raw(),
            },
            HeaderIssue::SpanOverflow | HeaderIssue::SizeExceedsPage => {
                Finding::EntrySpanOverflow {
                    location,
                    span: item.span(),
                }
            }
            other => Finding::EntryInconsistent {
                location,
                issue: other,
            },
        };
        out.emit(finding);
    }
    if let ValueShape::Variable {
        data_crc_ok: Some(false),
        ..
    } = item.shape()
    {
        out.emit(Finding::VariableDataCrcMismatch {
            location,
            key: item.key(),
        });
    }
    if let Some(issue) = item.key_issue() {
        out.emit(Finding::KeyInvalid { location, issue });
    }
}

/// Header fields of a recorded (already CRC-verified, consistent) item, re-read from the
/// partition without recomputing CRCs. `data` is only interpreted for namespace-table
/// entries (namespace index), blob indexes (size, chunk count/start) and blob data
/// (chunk size): all metadata.
#[derive(Clone, Copy)]
struct RawHead {
    ns: u8,
    ty: ItemType,
    chunk: u8,
    key: KeyName,
    data: [u8; 8],
}

fn raw_head(partition: &Partition<'_>, r: &ItemRef) -> Option<RawHead> {
    let page = partition.page(usize::try_from(r.page).ok()?)?;
    let raw: &[u8] = page.entry_raw(usize::from(r.entry))?;
    let [ns, ty, _span, chunk] = array_at::<4>(raw, 0)?;
    let key_field: [u8; KEY_FIELD_LEN] = array_at(raw, 8)?;
    Some(RawHead {
        ns,
        ty: ItemType::from_raw(ty),
        chunk,
        key: KeyName::from_field(&key_field).0,
        data: array_at(raw, 24)?,
    })
}

/// Namespace indexes 0..=255 as a 256-bit set.
struct NamespaceSet {
    bits: [u32; 8],
}

impl NamespaceSet {
    const fn new() -> Self {
        Self { bits: [0; 8] }
    }

    /// Inserts `ns`; returns `true` when it was not present.
    fn insert(&mut self, ns: u8) -> bool {
        let mask = 1u32 << (ns & 31);
        match self.bits.get_mut(usize::from(ns >> 5)) {
            Some(word) => {
                let fresh = (*word & mask) == 0;
                *word |= mask;
                fresh
            }
            None => false,
        }
    }
}

fn namespace_def(partition: &Partition<'_>, refs: &[ItemRef], ns: u8) -> Option<RawHead> {
    refs.iter()
        .filter_map(|r| raw_head(partition, r))
        .find(|h| h.ns == 0 && h.ty == ItemType::U8 && h.data.first() == Some(&ns))
}

fn namespace_named(partition: &Partition<'_>, refs: &[ItemRef], ns: u8, name: &str) -> bool {
    namespace_def(partition, refs, ns).is_some_and(|h| h.key.matches(name))
}

/// Size of blob data chunk `chunk` for (`ns`, `key`), if recorded.
fn blob_chunk_size(
    partition: &Partition<'_>,
    refs: &[ItemRef],
    ns: u8,
    key: &KeyName,
    chunk: u16,
) -> Option<u16> {
    let chunk = u8::try_from(chunk).ok()?;
    refs.iter()
        .filter_map(|r| raw_head(partition, r))
        .find(|h| h.ty == ItemType::BlobData && h.ns == ns && h.chunk == chunk && h.key == *key)
        .and_then(|h| u16_le_at(&h.data, 0))
}

/// `true` when a recorded blob index for (`ns`, `key`) covers chunk index `chunk`.
fn chunk_has_index(
    partition: &Partition<'_>,
    refs: &[ItemRef],
    ns: u8,
    key: &KeyName,
    chunk: u8,
) -> bool {
    refs.iter()
        .filter_map(|r| raw_head(partition, r))
        .any(|h| {
            if h.ty != ItemType::BlobIndex || h.ns != ns || h.key != *key {
                return false;
            }
            let count = u16::from(h.data.get(4).copied().unwrap_or(0));
            let start = u16::from(h.data.get(5).copied().unwrap_or(0));
            let chunk = u16::from(chunk);
            chunk >= start && chunk < start.saturating_add(count)
        })
}

fn check_blob_index<F: FnMut(Finding)>(
    partition: &Partition<'_>,
    refs: &[ItemRef],
    head: &RawHead,
    location: ItemLocation,
    out: &mut Emitter<F>,
) {
    let declared = u32_le_at(&head.data, 0).unwrap_or(0);
    let expected = head.data.get(4).copied().unwrap_or(0);
    let start = u16::from(head.data.get(5).copied().unwrap_or(0));
    let mut missing: u16 = 0;
    let mut found: u32 = 0;
    for k in 0..u16::from(expected) {
        match blob_chunk_size(partition, refs, head.ns, &head.key, start.saturating_add(k)) {
            Some(size) => found = found.saturating_add(u32::from(size)),
            None => missing = missing.saturating_add(1),
        }
    }
    if missing > 0 {
        out.emit(Finding::BlobChunksMissing {
            location,
            namespace: head.ns,
            key: head.key,
            missing,
            expected,
        });
    } else if found != declared {
        out.emit(Finding::BlobSizeMismatch {
            location,
            namespace: head.ns,
            key: head.key,
            declared,
            found,
        });
    }
}

fn cross_checks<'r, F: FnMut(Finding)>(
    partition: &Partition<'_>,
    policy: &AuditPolicy<'r>,
    refs: &[ItemRef],
    out: &mut Emitter<F>,
) {
    let builtin: &[SensitiveKeyRule<'r>] = if policy.builtin_rules {
        BUILTIN_SENSITIVE_KEYS
    } else {
        &[]
    };
    let mut ns_checked = NamespaceSet::new();

    for (j, rj) in refs.iter().enumerate() {
        let Some(hj) = raw_head(partition, rj) else {
            continue;
        };
        let location = rj.location();

        // 1. Namespace index defined? Checked once per index, at its first item.
        if hj.ns != 0 && ns_checked.insert(hj.ns) && namespace_def(partition, refs, hj.ns).is_none()
        {
            out.emit(Finding::UnknownNamespaceIndex {
                location,
                namespace: hj.ns,
            });
        }

        // 2. Duplicate (namespace, key, chunk index) among active/full pages.
        if !rj.freeing {
            let earlier = refs.get(..j).unwrap_or(&[]);
            let duplicate = earlier.iter().find(|ri| {
                !ri.freeing
                    && raw_head(partition, ri)
                        .is_some_and(|hi| hi.ns == hj.ns && hi.chunk == hj.chunk && hi.key == hj.key)
            });
            if let Some(ri) = duplicate {
                out.emit(Finding::DuplicateKey {
                    namespace: hj.ns,
                    key: hj.key,
                    first: ri.location(),
                    second: location,
                });
            }
        }

        // 3. Blob accounting.
        match hj.ty {
            ItemType::BlobData => {
                if !chunk_has_index(partition, refs, hj.ns, &hj.key, hj.chunk) {
                    out.emit(Finding::OrphanBlobChunk {
                        location,
                        namespace: hj.ns,
                        key: hj.key,
                        chunk_index: hj.chunk,
                    });
                }
            }
            ItemType::BlobIndex => check_blob_index(partition, refs, &hj, location, out),
            _ => {}
        }

        // 4. Well-known sensitive keys (reported once per item; blob data chunks are
        //    covered by their blob index).
        if hj.ns != 0 && hj.ty != ItemType::BlobData {
            let rule = builtin.iter().chain(policy.extra_rules.iter()).find(|rule| {
                hj.key.matches(rule.key) && namespace_named(partition, refs, hj.ns, rule.namespace)
            });
            if let Some(rule) = rule {
                out.emit(Finding::SensitiveKeyPresent {
                    location,
                    namespace: hj.ns,
                    key: hj.key,
                    category: rule.category,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_set() {
        let mut s = NamespaceSet::new();
        assert!(s.insert(0));
        assert!(!s.insert(0));
        assert!(s.insert(255));
        assert!(!s.insert(255));
        assert!(s.insert(31));
        assert!(s.insert(32));
    }

    #[test]
    fn policy_builders() {
        const RULES: &[SensitiveKeyRule<'static>] =
            &[SensitiveKeyRule::new("app", "api_token", SensitiveCategory::Credential)];
        let p = AuditPolicy::new()
            .with_sensitive_keys(RULES)
            .with_builtin_sensitive_keys(false)
            .with_max_pages(3);
        assert_eq!(p.max_pages(), 3);
        assert!(!p.builtin_rules);
        assert_eq!(p.extra_rules.len(), 1);
        assert_eq!(AuditPolicy::default().max_pages(), AuditPolicy::DEFAULT_MAX_PAGES);
    }

    #[test]
    fn builtin_rules_fit_key_limits() {
        for rule in BUILTIN_SENSITIVE_KEYS {
            assert!(KeyName::new(rule.namespace).is_some());
            assert!(KeyName::new(rule.key).is_some());
        }
    }
}
