//! Typed findings and the bounded findings sink.

use core::fmt;

use crate::report::ReportKind;
use crate::usage::Usage;

/// How a finding should be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational; nothing is wrong.
    Info,
    /// Security policy heuristic: legal, may be benign, needs human review.
    Review,
    /// Legal or tolerated by hosts, but inconsistent or suspicious.
    Warning,
    /// Violates HID 1.11 or makes the descriptor uninterpretable.
    Error,
}

/// What was found. Variants carry descriptor values only, never report data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    // ----- tokenizer ------------------------------------------------------
    /// An item runs past the end of the descriptor; interpretation stopped.
    Truncated {
        /// Bytes the item needs.
        needed: usize,
        /// Bytes remaining.
        available: usize,
    },
    /// Short item with reserved type 3 (other than the long-item prefix).
    ReservedItemType {
        /// Prefix byte.
        prefix: u8,
    },
    /// Reserved tag for its item type.
    ReservedTag {
        /// Prefix byte.
        prefix: u8,
    },
    /// Long item (reserved for future use); skipped.
    LongItem {
        /// `bLongItemTag`.
        tag: u8,
        /// `bDataSize`.
        size: u8,
    },
    // ----- collections ------------------------------------------------------
    /// End Collection without an open collection.
    EndCollectionWithoutCollection,
    /// Collections still open at the end of the descriptor.
    UnclosedCollections {
        /// Number of open collections.
        open: u32,
    },
    /// Nesting deeper than the configured limit (reported once).
    CollectionDepthExceeded {
        /// Configured limit.
        limit: u32,
    },
    /// Reserved collection type (0x07–0x7F) or a value above 0xFF.
    ReservedCollectionType {
        /// Collection item data.
        value: u32,
    },
    /// Application collection without any pending Usage.
    ApplicationWithoutUsage,
    /// Input/Output/Feature item outside every collection.
    MainItemOutsideCollection,
    // ----- global state ---------------------------------------------------
    /// Pop with an empty global stack.
    PopWithoutPush,
    /// Push beyond [`GLOBAL_STACK_DEPTH`](crate::GLOBAL_STACK_DEPTH); the
    /// state was not saved.
    GlobalStackOverflow {
        /// Stack capacity.
        capacity: u8,
    },
    /// Pushed global states never popped (informational).
    UnpoppedGlobalState {
        /// Remaining stack depth.
        depth: u8,
    },
    /// Usage Page value above 0xFFFF (truncated to 16 bits).
    UsagePageOutOfRange {
        /// Raw value.
        value: u32,
    },
    // ----- reports ----------------------------------------------------------
    /// Report ID 0 is reserved (HID 1.11 §6.2.2.7); the item is ignored.
    ReportIdZero,
    /// Report ID above 255; the item is ignored.
    ReportIdOutOfRange {
        /// Raw value.
        value: u32,
    },
    /// Data items both with and without a Report ID (reported once). If any
    /// Report ID is used, every report must carry one.
    ReportIdMixed,
    /// Report Size × Report Count overflows 32 bits; the item is not counted.
    ReportFieldOverflow {
        /// Report Size.
        report_size: u32,
        /// Report Count.
        report_count: u32,
    },
    /// A report's total bit length overflows 32 bits (saturated).
    ReportTotalOverflow {
        /// Report ID (`None` = no ID).
        report_id: Option<u8>,
        /// Report kind.
        kind: ReportKind,
    },
    /// A report's total bit length exceeds the configured limit.
    LargeReport {
        /// Report ID (`None` = no ID).
        report_id: Option<u8>,
        /// Report kind.
        kind: ReportKind,
        /// Total bits.
        bits: u32,
    },
    /// Logical Minimum above Logical Maximum at a data item.
    LogicalRangeInverted {
        /// Logical Minimum (signed).
        minimum: i32,
        /// Logical Maximum as interpreted (see `docs/design.md`).
        maximum: i64,
    },
    /// The report table is full; further report IDs are not tracked (once).
    ReportTableFull {
        /// Table capacity.
        capacity: usize,
    },
    /// The application table is full; further applications are not recorded (once).
    ApplicationTableFull {
        /// Table capacity.
        capacity: usize,
    },
    // ----- policy -----------------------------------------------------------
    /// Application collection with usage Generic Desktop / Keyboard. Useful for
    /// "unexpected keyboard" policies.
    KeyboardApplication {
        /// The application usage.
        usage: Usage,
    },
    /// A vendor-defined usage page (0xFF00–0xFFFF) is used (reported once).
    VendorDefinedUsagePage {
        /// The first vendor page seen.
        page: u16,
    },
}

impl FindingKind {
    /// Severity of this finding.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::LongItem { .. }
            | Self::UnpoppedGlobalState { .. }
            | Self::ReportTableFull { .. }
            | Self::ApplicationTableFull { .. }
            | Self::KeyboardApplication { .. } => Severity::Info,
            Self::VendorDefinedUsagePage { .. } => Severity::Review,
            Self::ReservedItemType { .. }
            | Self::ReservedTag { .. }
            | Self::CollectionDepthExceeded { .. }
            | Self::ReservedCollectionType { .. }
            | Self::ApplicationWithoutUsage
            | Self::MainItemOutsideCollection
            | Self::UsagePageOutOfRange { .. }
            | Self::LargeReport { .. }
            | Self::LogicalRangeInverted { .. } => Severity::Warning,
            Self::Truncated { .. }
            | Self::EndCollectionWithoutCollection
            | Self::UnclosedCollections { .. }
            | Self::PopWithoutPush
            | Self::GlobalStackOverflow { .. }
            | Self::ReportIdZero
            | Self::ReportIdOutOfRange { .. }
            | Self::ReportIdMixed
            | Self::ReportFieldOverflow { .. }
            | Self::ReportTotalOverflow { .. } => Severity::Error,
        }
    }

    /// Stable machine-readable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Truncated { .. } => "hid.truncated",
            Self::ReservedItemType { .. } => "hid.reserved_item_type",
            Self::ReservedTag { .. } => "hid.reserved_tag",
            Self::LongItem { .. } => "hid.long_item",
            Self::EndCollectionWithoutCollection => "hid.end_collection_without_collection",
            Self::UnclosedCollections { .. } => "hid.unclosed_collections",
            Self::CollectionDepthExceeded { .. } => "hid.collection_depth_exceeded",
            Self::ReservedCollectionType { .. } => "hid.reserved_collection_type",
            Self::ApplicationWithoutUsage => "hid.application_without_usage",
            Self::MainItemOutsideCollection => "hid.main_item_outside_collection",
            Self::PopWithoutPush => "hid.pop_without_push",
            Self::GlobalStackOverflow { .. } => "hid.global_stack_overflow",
            Self::UnpoppedGlobalState { .. } => "hid.unpopped_global_state",
            Self::UsagePageOutOfRange { .. } => "hid.usage_page_out_of_range",
            Self::ReportIdZero => "hid.report_id_zero",
            Self::ReportIdOutOfRange { .. } => "hid.report_id_out_of_range",
            Self::ReportIdMixed => "hid.report_id_mixed",
            Self::ReportFieldOverflow { .. } => "hid.report_field_overflow",
            Self::ReportTotalOverflow { .. } => "hid.report_total_overflow",
            Self::LargeReport { .. } => "hid.large_report",
            Self::LogicalRangeInverted { .. } => "hid.logical_range_inverted",
            Self::ReportTableFull { .. } => "hid.report_table_full",
            Self::ApplicationTableFull { .. } => "hid.application_table_full",
            Self::KeyboardApplication { .. } => "hid.policy.keyboard_application",
            Self::VendorDefinedUsagePage { .. } => "hid.policy.vendor_defined_usage_page",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated { needed, available } => write!(
                f,
                "item needs {needed} bytes but {available} remain; interpretation stopped"
            ),
            Self::ReservedItemType { prefix } => {
                write!(f, "item prefix {prefix:#04x} uses reserved item type 3")
            }
            Self::ReservedTag { prefix } => {
                write!(f, "item prefix {prefix:#04x} uses a reserved tag")
            }
            Self::LongItem { tag, size } => {
                write!(f, "long item tag {tag:#04x} with {size} data bytes skipped")
            }
            Self::EndCollectionWithoutCollection => {
                f.write_str("end collection without an open collection")
            }
            Self::UnclosedCollections { open } => {
                write!(f, "{open} collection(s) still open at end of descriptor")
            }
            Self::CollectionDepthExceeded { limit } => {
                write!(f, "collection nesting exceeds the limit of {limit}")
            }
            Self::ReservedCollectionType { value } => {
                write!(f, "collection type {value:#x} is reserved")
            }
            Self::ApplicationWithoutUsage => f.write_str("application collection has no usage"),
            Self::MainItemOutsideCollection => {
                f.write_str("input/output/feature item outside any collection")
            }
            Self::PopWithoutPush => f.write_str("pop without a matching push"),
            Self::GlobalStackOverflow { capacity } => {
                write!(f, "push exceeds the global stack capacity of {capacity}")
            }
            Self::UnpoppedGlobalState { depth } => {
                write!(f, "{depth} pushed global state(s) never popped")
            }
            Self::UsagePageOutOfRange { value } => {
                write!(f, "usage page {value:#x} exceeds 16 bits")
            }
            Self::ReportIdZero => f.write_str("report id 0 is reserved"),
            Self::ReportIdOutOfRange { value } => write!(f, "report id {value} exceeds 255"),
            Self::ReportIdMixed => f.write_str("data items both with and without a report id"),
            Self::ReportFieldOverflow {
                report_size,
                report_count,
            } => write!(
                f,
                "report size {report_size} x report count {report_count} overflows 32 bits"
            ),
            Self::ReportTotalOverflow { report_id, kind } => write!(
                f,
                "{kind:?} report {report_id:?} total size overflows 32 bits"
            ),
            Self::LargeReport {
                report_id,
                kind,
                bits,
            } => write!(f, "{kind:?} report {report_id:?} is {bits} bits long"),
            Self::LogicalRangeInverted { minimum, maximum } => write!(
                f,
                "logical minimum {minimum} exceeds logical maximum {maximum}"
            ),
            Self::ReportTableFull { capacity } => {
                write!(f, "report table full ({capacity}); later reports not tracked")
            }
            Self::ApplicationTableFull { capacity } => write!(
                f,
                "application table full ({capacity}); later applications not recorded"
            ),
            Self::KeyboardApplication { usage } => write!(
                f,
                "keyboard application collection ({:#06x}/{:#06x}); verify a keyboard is expected",
                usage.page, usage.id
            ),
            Self::VendorDefinedUsagePage { page } => write!(
                f,
                "vendor-defined usage page {page:#06x}; review the opaque vendor channel"
            ),
        }
    }
}

/// One finding: what was found and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Finding {
    /// Byte offset of the item the finding refers to (descriptor length for
    /// end-of-descriptor findings).
    pub offset: usize,
    /// What was found.
    pub kind: FindingKind,
}

impl Finding {
    /// Severity of the finding.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.kind.severity()
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{:?}] {} at offset {}: {}",
            self.kind.severity(),
            self.kind.code(),
            self.offset,
            self.kind
        )
    }
}

/// Bounded findings sink with capacity `N`.
///
/// When full, further findings are counted in [`Findings::dropped`] and
/// discarded; interpretation continues. RAM: `N * size_of::<Option<Finding>>()`
/// plus two counters (estimate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: u32,
}

impl<const N: usize> Findings<N> {
    /// Empty sink.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Record a finding. Returns `false` (and counts it as dropped) if full.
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

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if no finding is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings discarded because the sink was full (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Stored findings in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().take(self.len).flatten()
    }

    /// Highest severity among stored findings, if any.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }

    /// `true` if a stored finding satisfies `predicate`.
    pub fn any(&self, predicate: impl Fn(&FindingKind) -> bool) -> bool {
        self.iter().any(|f| predicate(&f.kind))
    }

    /// Remove all findings and reset the dropped counter.
    pub fn clear(&mut self) {
        *self = Self::new();
    }
}

impl<const N: usize> Default for Findings<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn sink_bounds() {
        let mut f: Findings<1> = Findings::new();
        let x = Finding {
            offset: 0,
            kind: FindingKind::ReportIdZero,
        };
        assert!(f.push(x));
        assert!(!f.push(x));
        assert_eq!((f.len(), f.dropped()), (1, 1));
        assert_eq!(f.max_severity(), Some(Severity::Error));
    }

    #[test]
    fn display_and_codes() {
        let k = FindingKind::KeyboardApplication {
            usage: Usage::new(1, 6),
        };
        assert_eq!(k.severity(), Severity::Info);
        assert!(k.code().starts_with("hid.policy."));
        let text = Finding { offset: 4, kind: k }.to_string();
        assert!(text.contains("offset 4"));
        assert!(text.contains("0x0006"));
    }
}
