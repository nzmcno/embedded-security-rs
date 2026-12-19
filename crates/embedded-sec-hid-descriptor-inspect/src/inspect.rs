//! Bounded interpreter producing a [`Summary`] and [`Finding`]s
//! (HID 1.11 §6.2.2.4–§6.2.2.8; Report ID rules in §6.2.2.7).

use crate::error::Error;
use crate::finding::{Finding, FindingKind, Findings};
use crate::item::{GlobalTag, Item, ItemKind, Items, LocalTag, LongItem, MainTag, ShortItem};
use crate::report::{ReportKind, ReportTotals};
use crate::usage::{Usage, PAGE_VENDOR_FIRST};

/// Capacity of the Push/Pop global state stack.
pub const GLOBAL_STACK_DEPTH: usize = 8;

/// Collection type value of an Application collection (HID 1.11 §6.2.2.6).
const COLLECTION_APPLICATION: u32 = 0x01;

/// Caller-tunable limits. Exceeding a limit produces a finding; it never
/// changes how much input is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Nesting depth above which `CollectionDepthExceeded` is reported (once).
    pub max_collection_depth: u32,
    /// Report bit length above which `LargeReport` is reported (heuristic).
    pub large_report_bits: u32,
}

impl Limits {
    /// Defaults: depth 16, large report above 8192 bits (1 KiB).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_collection_depth: 16,
            large_report_bits: 8192,
        }
    }

    /// Set the collection depth limit.
    #[must_use]
    pub fn with_max_collection_depth(mut self, depth: u32) -> Self {
        self.max_collection_depth = depth;
        self
    }

    /// Set the large-report threshold in bits.
    #[must_use]
    pub fn with_large_report_bits(mut self, bits: u32) -> Self {
        self.large_report_bits = bits;
        self
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::new()
    }
}

/// Interpretation summary with room for `R` report IDs and `A` top-level
/// application usages.
///
/// RAM (estimate): `R * 16 + A * 4 + 80` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary<const R: usize, const A: usize> {
    items: u32,
    main_items: u32,
    collections: u32,
    max_depth: u32,
    applications: [Usage; A],
    application_len: usize,
    applications_dropped: u32,
    report_ids: [u32; 8],
    reports: [ReportTotals; R],
    report_len: usize,
    reports_dropped: bool,
    has_keyboard: bool,
    vendor_page_items: u32,
    complete: bool,
}

impl<const R: usize, const A: usize> Summary<R, A> {
    const fn new() -> Self {
        Self {
            items: 0,
            main_items: 0,
            collections: 0,
            max_depth: 0,
            applications: [Usage::new(0, 0); A],
            application_len: 0,
            applications_dropped: 0,
            report_ids: [0; 8],
            reports: [ReportTotals::empty(None); R],
            report_len: 0,
            reports_dropped: false,
            has_keyboard: false,
            vendor_page_items: 0,
            complete: true,
        }
    }

    /// Items tokenized (short and long, saturating).
    #[must_use]
    pub const fn items(&self) -> u32 {
        self.items
    }

    /// Main items seen (saturating).
    #[must_use]
    pub const fn main_items(&self) -> u32 {
        self.main_items
    }

    /// Collection items seen (saturating).
    #[must_use]
    pub const fn collections(&self) -> u32 {
        self.collections
    }

    /// Deepest collection nesting reached.
    #[must_use]
    pub const fn max_depth(&self) -> u32 {
        self.max_depth
    }

    /// Usages of top-level Application collections, in order (at most `A`).
    #[must_use]
    pub fn applications(&self) -> &[Usage] {
        self.applications.get(..self.application_len).unwrap_or(&[])
    }

    /// Top-level applications not recorded because the table was full.
    #[must_use]
    pub const fn applications_dropped(&self) -> u32 {
        self.applications_dropped
    }

    /// `true` if a Report ID item with this value (1..=255) was seen.
    #[must_use]
    pub fn uses_report_id(&self, id: u8) -> bool {
        self.report_ids
            .get(usize::from(id >> 5))
            .is_some_and(|word| word & (1u32 << (id & 31)) != 0)
    }

    /// Number of distinct report IDs declared.
    #[must_use]
    pub fn report_id_count(&self) -> u32 {
        self.report_ids.iter().map(|word| word.count_ones()).sum()
    }

    /// Per-report totals, in first-use order (at most `R`).
    #[must_use]
    pub fn reports(&self) -> &[ReportTotals] {
        self.reports.get(..self.report_len).unwrap_or(&[])
    }

    /// Totals for one report ID (`None` = descriptor without report IDs).
    #[must_use]
    pub fn report(&self, report_id: Option<u8>) -> Option<&ReportTotals> {
        self.reports().iter().find(|r| r.report_id == report_id)
    }

    /// `true` if some report could not be tracked because the table was full.
    #[must_use]
    pub const fn reports_dropped(&self) -> bool {
        self.reports_dropped
    }

    /// `true` if any Application collection uses Generic Desktop / Keyboard.
    #[must_use]
    pub const fn has_keyboard(&self) -> bool {
        self.has_keyboard
    }

    /// Number of Usage Page items (or extended usages) naming a vendor page.
    #[must_use]
    pub const fn vendor_page_items(&self) -> u32 {
        self.vendor_page_items
    }

    /// `true` if the whole descriptor was tokenized without truncation.
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.complete
    }
}

/// Global item state that Push/Pop saves and restores.
#[derive(Debug, Clone, Copy)]
struct Globals {
    usage_page: u16,
    logical_minimum: i32,
    logical_maximum_signed: i32,
    logical_maximum_unsigned: u32,
    report_size: u32,
    report_count: u32,
    report_id: Option<u8>,
}

impl Globals {
    const INITIAL: Self = Self {
        usage_page: 0,
        logical_minimum: 0,
        logical_maximum_signed: 0,
        logical_maximum_unsigned: 0,
        report_size: 0,
        report_count: 0,
        report_id: None,
    };

    /// Logical Maximum as interpreted: unsigned when Logical Minimum is
    /// non-negative, signed otherwise (see `docs/design.md`).
    fn logical_maximum(&self) -> i64 {
        if self.logical_minimum >= 0 {
            i64::from(self.logical_maximum_unsigned)
        } else {
            i64::from(self.logical_maximum_signed)
        }
    }
}

/// A Usage local item before the Main item resolves its page.
#[derive(Debug, Clone, Copy)]
enum PendingUsage {
    /// 4-byte usage carrying its own page.
    Extended(Usage),
    /// 1- or 2-byte usage ID; page comes from the Usage Page global.
    Id(u16),
}

impl PendingUsage {
    fn resolve(self, page: u16) -> Usage {
        match self {
            Self::Extended(usage) => usage,
            Self::Id(id) => Usage::new(page, id),
        }
    }
}

fn emit<const F: usize>(findings: &mut Findings<F>, offset: usize, kind: FindingKind) {
    // A full sink counts the finding as dropped; interpretation continues.
    let _stored = findings.push(Finding { offset, kind });
}

struct Interpreter<'r, const R: usize, const A: usize, const F: usize> {
    limits: &'r Limits,
    findings: &'r mut Findings<F>,
    summary: Summary<R, A>,
    globals: Globals,
    stack: [Globals; GLOBAL_STACK_DEPTH],
    stack_len: usize,
    /// Pushes that did not fit; matched by later Pops without restoring.
    overflow_pushes: u32,
    first_usage: Option<PendingUsage>,
    usage_minimum: Option<PendingUsage>,
    depth: u32,
    depth_reported: bool,
    data_without_id: bool,
    data_with_id: bool,
    mixed_reported: bool,
    vendor_reported: bool,
    report_table_reported: bool,
    application_table_reported: bool,
}

impl<'r, const R: usize, const A: usize, const F: usize> Interpreter<'r, R, A, F> {
    fn new(limits: &'r Limits, findings: &'r mut Findings<F>) -> Self {
        Self {
            limits,
            findings,
            summary: Summary::new(),
            globals: Globals::INITIAL,
            stack: [Globals::INITIAL; GLOBAL_STACK_DEPTH],
            stack_len: 0,
            overflow_pushes: 0,
            first_usage: None,
            usage_minimum: None,
            depth: 0,
            depth_reported: false,
            data_without_id: false,
            data_with_id: false,
            mixed_reported: false,
            vendor_reported: false,
            report_table_reported: false,
            application_table_reported: false,
        }
    }

    fn emit(&mut self, offset: usize, kind: FindingKind) {
        emit(&mut *self.findings, offset, kind);
    }

    fn short(&mut self, item: &ShortItem<'_>) {
        match item.kind() {
            ItemKind::Main(tag) => {
                self.summary.main_items = self.summary.main_items.saturating_add(1);
                self.main(tag, item);
                // Local items apply only to the next Main item (HID 1.11 §6.2.2.8).
                self.first_usage = None;
                self.usage_minimum = None;
            }
            ItemKind::Global(tag) => self.global(tag, item),
            ItemKind::Local(tag) => self.local(tag, item),
            ItemKind::Reserved(_) => self.emit(
                item.offset(),
                FindingKind::ReservedItemType {
                    prefix: item.prefix(),
                },
            ),
        }
    }

    fn long(&mut self, item: &LongItem<'_>) {
        // `bDataSize` is one byte, so the data length always fits in a u8.
        let size = u8::try_from(item.data().len()).unwrap_or(u8::MAX);
        self.emit(
            item.offset(),
            FindingKind::LongItem {
                tag: item.long_tag(),
                size,
            },
        );
    }

    fn main(&mut self, tag: MainTag, item: &ShortItem<'_>) {
        let offset = item.offset();
        match tag {
            MainTag::Input => self.data(ReportKind::Input, offset),
            MainTag::Output => self.data(ReportKind::Output, offset),
            MainTag::Feature => self.data(ReportKind::Feature, offset),
            MainTag::Collection => self.collection(item),
            MainTag::EndCollection => {
                if self.depth == 0 {
                    self.emit(offset, FindingKind::EndCollectionWithoutCollection);
                } else {
                    self.depth -= 1;
                }
            }
            MainTag::Reserved(_) => self.emit(
                offset,
                FindingKind::ReservedTag {
                    prefix: item.prefix(),
                },
            ),
        }
    }

    fn pending_collection_usage(&self) -> Option<Usage> {
        self.first_usage
            .or(self.usage_minimum)
            .map(|pending| pending.resolve(self.globals.usage_page))
    }

    fn collection(&mut self, item: &ShortItem<'_>) {
        let offset = item.offset();
        let collection_type = item.unsigned();
        self.summary.collections = self.summary.collections.saturating_add(1);

        if (0x07..=0x7F).contains(&collection_type) || collection_type > 0xFF {
            self.emit(
                offset,
                FindingKind::ReservedCollectionType {
                    value: collection_type,
                },
            );
        }
        if collection_type == COLLECTION_APPLICATION {
            match self.pending_collection_usage() {
                Some(usage) => {
                    if self.depth == 0 {
                        self.record_application(usage, offset);
                    }
                    if usage.is_keyboard() {
                        self.summary.has_keyboard = true;
                        self.emit(offset, FindingKind::KeyboardApplication { usage });
                    }
                }
                None => self.emit(offset, FindingKind::ApplicationWithoutUsage),
            }
        }

        self.depth = self.depth.saturating_add(1);
        if self.depth > self.summary.max_depth {
            self.summary.max_depth = self.depth;
        }
        if self.depth > self.limits.max_collection_depth && !self.depth_reported {
            self.depth_reported = true;
            self.emit(
                offset,
                FindingKind::CollectionDepthExceeded {
                    limit: self.limits.max_collection_depth,
                },
            );
        }
    }

    fn record_application(&mut self, usage: Usage, offset: usize) {
        let index = self.summary.application_len;
        if let Some(slot) = self.summary.applications.get_mut(index) {
            *slot = usage;
            self.summary.application_len = index + 1;
        } else {
            self.summary.applications_dropped = self.summary.applications_dropped.saturating_add(1);
            if !self.application_table_reported {
                self.application_table_reported = true;
                self.emit(offset, FindingKind::ApplicationTableFull { capacity: A });
            }
        }
    }

    fn data(&mut self, kind: ReportKind, offset: usize) {
        if self.depth == 0 {
            self.emit(offset, FindingKind::MainItemOutsideCollection);
        }

        let minimum = self.globals.logical_minimum;
        let maximum = self.globals.logical_maximum();
        if i64::from(minimum) > maximum {
            self.emit(offset, FindingKind::LogicalRangeInverted { minimum, maximum });
        }

        let report_id = self.globals.report_id;
        if report_id.is_some() {
            self.data_with_id = true;
        } else {
            self.data_without_id = true;
        }
        if self.data_with_id && self.data_without_id && !self.mixed_reported {
            self.mixed_reported = true;
            self.emit(offset, FindingKind::ReportIdMixed);
        }

        let report_size = self.globals.report_size;
        let report_count = self.globals.report_count;
        let Some(bits) = report_size.checked_mul(report_count) else {
            self.emit(
                offset,
                FindingKind::ReportFieldOverflow {
                    report_size,
                    report_count,
                },
            );
            return;
        };
        self.add_bits(report_id, kind, bits, offset);
    }

    fn add_bits(&mut self, report_id: Option<u8>, kind: ReportKind, bits: u32, offset: usize) {
        let used = self.summary.report_len;
        let existing = self
            .summary
            .reports
            .iter()
            .take(used)
            .position(|r| r.report_id == report_id);
        let index = match existing {
            Some(index) => index,
            None => {
                let Some(slot) = self.summary.reports.get_mut(used) else {
                    self.summary.reports_dropped = true;
                    if !self.report_table_reported {
                        self.report_table_reported = true;
                        self.emit(offset, FindingKind::ReportTableFull { capacity: R });
                    }
                    return;
                };
                *slot = ReportTotals::empty(report_id);
                self.summary.report_len = used + 1;
                used
            }
        };
        let Some(entry) = self.summary.reports.get_mut(index) else {
            return;
        };
        let total = entry.bits_mut(kind);
        if *total == u32::MAX {
            // Already saturated and reported.
            return;
        }
        let overflowed = match total.checked_add(bits) {
            Some(sum) => {
                *total = sum;
                false
            }
            None => {
                *total = u32::MAX;
                true
            }
        };
        if overflowed {
            self.emit(offset, FindingKind::ReportTotalOverflow { report_id, kind });
        }
    }

    fn note_vendor_page(&mut self, page: u16, offset: usize) {
        if page < PAGE_VENDOR_FIRST {
            return;
        }
        self.summary.vendor_page_items = self.summary.vendor_page_items.saturating_add(1);
        if !self.vendor_reported {
            self.vendor_reported = true;
            self.emit(offset, FindingKind::VendorDefinedUsagePage { page });
        }
    }

    fn global(&mut self, tag: GlobalTag, item: &ShortItem<'_>) {
        let offset = item.offset();
        match tag {
            GlobalTag::UsagePage => {
                let value = item.unsigned();
                let page = match u16::try_from(value) {
                    Ok(page) => page,
                    Err(_) => {
                        self.emit(offset, FindingKind::UsagePageOutOfRange { value });
                        let [lo, hi, _, _] = value.to_le_bytes();
                        u16::from_le_bytes([lo, hi])
                    }
                };
                self.globals.usage_page = page;
                self.note_vendor_page(page, offset);
            }
            GlobalTag::LogicalMinimum => self.globals.logical_minimum = item.signed(),
            GlobalTag::LogicalMaximum => {
                self.globals.logical_maximum_signed = item.signed();
                self.globals.logical_maximum_unsigned = item.unsigned();
            }
            // Accepted and saved/restored by Push/Pop conceptually, but not
            // needed for the summary.
            GlobalTag::PhysicalMinimum
            | GlobalTag::PhysicalMaximum
            | GlobalTag::UnitExponent
            | GlobalTag::Unit => {}
            GlobalTag::ReportSize => self.globals.report_size = item.unsigned(),
            GlobalTag::ReportCount => self.globals.report_count = item.unsigned(),
            GlobalTag::ReportId => {
                let value = item.unsigned();
                match u8::try_from(value) {
                    Ok(0) => self.emit(offset, FindingKind::ReportIdZero),
                    Ok(id) => {
                        self.globals.report_id = Some(id);
                        if let Some(word) = self.summary.report_ids.get_mut(usize::from(id >> 5)) {
                            *word |= 1u32 << (id & 31);
                        }
                    }
                    Err(_) => self.emit(offset, FindingKind::ReportIdOutOfRange { value }),
                }
            }
            GlobalTag::Push => {
                if let Some(slot) = self.stack.get_mut(self.stack_len) {
                    *slot = self.globals;
                    self.stack_len += 1;
                } else {
                    self.overflow_pushes = self.overflow_pushes.saturating_add(1);
                    self.emit(
                        offset,
                        FindingKind::GlobalStackOverflow {
                            capacity: u8::try_from(GLOBAL_STACK_DEPTH).unwrap_or(u8::MAX),
                        },
                    );
                }
            }
            GlobalTag::Pop => {
                if self.overflow_pushes > 0 {
                    // Matches a Push whose state was never saved.
                    self.overflow_pushes -= 1;
                } else if self.stack_len > 0 {
                    self.stack_len -= 1;
                    if let Some(saved) = self.stack.get(self.stack_len) {
                        self.globals = *saved;
                    }
                } else {
                    self.emit(offset, FindingKind::PopWithoutPush);
                }
            }
            GlobalTag::Reserved(_) => self.emit(
                offset,
                FindingKind::ReservedTag {
                    prefix: item.prefix(),
                },
            ),
        }
    }

    fn pending_usage(&mut self, item: &ShortItem<'_>) -> PendingUsage {
        let value = item.unsigned();
        if item.data().len() == 4 {
            let usage = Usage::from_extended(value);
            self.note_vendor_page(usage.page, item.offset());
            PendingUsage::Extended(usage)
        } else {
            // 0-, 1- or 2-byte data always fits in 16 bits.
            PendingUsage::Id(u16::try_from(value).unwrap_or(u16::MAX))
        }
    }

    fn local(&mut self, tag: LocalTag, item: &ShortItem<'_>) {
        match tag {
            LocalTag::Usage => {
                let pending = self.pending_usage(item);
                if self.first_usage.is_none() {
                    self.first_usage = Some(pending);
                }
            }
            LocalTag::UsageMinimum => {
                let pending = self.pending_usage(item);
                if self.usage_minimum.is_none() {
                    self.usage_minimum = Some(pending);
                }
            }
            LocalTag::UsageMaximum
            | LocalTag::DesignatorIndex
            | LocalTag::DesignatorMinimum
            | LocalTag::DesignatorMaximum
            | LocalTag::StringIndex
            | LocalTag::StringMinimum
            | LocalTag::StringMaximum
            | LocalTag::Delimiter => {}
            LocalTag::Reserved(_) => self.emit(
                item.offset(),
                FindingKind::ReservedTag {
                    prefix: item.prefix(),
                },
            ),
        }
    }

    fn finish(mut self, end_offset: usize) -> Summary<R, A> {
        if self.summary.complete {
            if self.depth > 0 {
                self.emit(end_offset, FindingKind::UnclosedCollections { open: self.depth });
            }
            if self.stack_len > 0 {
                self.emit(
                    end_offset,
                    FindingKind::UnpoppedGlobalState {
                        depth: u8::try_from(self.stack_len).unwrap_or(u8::MAX),
                    },
                );
            }
        }
        let threshold = self.limits.large_report_bits;
        for index in 0..self.summary.report_len {
            let Some(entry) = self.summary.reports.get(index).copied() else {
                break;
            };
            for kind in [ReportKind::Input, ReportKind::Output, ReportKind::Feature] {
                let bits = entry.bits(kind);
                // Saturated totals were already reported as overflow.
                if bits > threshold && bits != u32::MAX {
                    self.emit(
                        end_offset,
                        FindingKind::LargeReport {
                            report_id: entry.report_id,
                            kind,
                            bits,
                        },
                    );
                }
            }
        }
        self.summary
    }
}

/// Interpret a HID report descriptor.
///
/// Never fails and never panics: structural problems become findings, and a
/// truncated item ends interpretation with
/// [`FindingKind::Truncated`] and [`Summary::complete`] `== false`.
/// End-of-descriptor findings use `descriptor.len()` as their offset.
///
/// `R` bounds the report table, `A` the top-level application list and `F`
/// the findings sink; exhaustion is reported once and counted.
pub fn inspect<const R: usize, const A: usize, const F: usize>(
    descriptor: &[u8],
    limits: &Limits,
    findings: &mut Findings<F>,
) -> Summary<R, A> {
    let mut interpreter: Interpreter<'_, R, A, F> = Interpreter::new(limits, findings);
    for item in Items::new(descriptor) {
        match item {
            Ok(item) => {
                interpreter.summary.items = interpreter.summary.items.saturating_add(1);
                match item {
                    Item::Short(short) => interpreter.short(&short),
                    Item::Long(long) => interpreter.long(&long),
                }
            }
            Err(Error::Truncated {
                offset,
                needed,
                available,
            }) => {
                // The tokenizer is fused: this is the last iteration.
                interpreter.summary.complete = false;
                interpreter.emit(offset, FindingKind::Truncated { needed, available });
            }
        }
    }
    interpreter.finish(descriptor.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_pop_restores_globals() {
        // Usage Page 1, Push, Usage Page 0xFF00, Pop, Usage 6, Collection(App), End.
        let d = [
            0x05, 0x01, // Usage Page (Generic Desktop)
            0xA4, // Push
            0x06, 0x00, 0xFF, // Usage Page (0xFF00)
            0xB4, // Pop → page 1 again
            0x09, 0x06, // Usage (Keyboard)
            0xA1, 0x01, // Collection (Application)
            0xC0, // End Collection
        ];
        let mut f: Findings<8> = Findings::new();
        let s: Summary<4, 4> = inspect(&d, &Limits::new(), &mut f);
        assert_eq!(s.applications(), &[Usage::new(1, 6)]);
        assert!(s.has_keyboard());
        assert_eq!(s.vendor_page_items(), 1);
        assert!(f.any(|k| matches!(k, FindingKind::VendorDefinedUsagePage { page: 0xFF00 })));
        assert!(!f.any(|k| matches!(k, FindingKind::PopWithoutPush)));
    }

    #[test]
    fn overflowed_push_is_matched_by_pop() {
        let mut d = [0xA4u8; 18];
        // 9 pushes then 9 pops: the 9th push overflows, the 9th pop matches it.
        for b in d.iter_mut().skip(9) {
            *b = 0xB4;
        }
        let mut f: Findings<8> = Findings::new();
        let _: Summary<1, 1> = inspect(&d, &Limits::new(), &mut f);
        assert!(f.any(|k| matches!(k, FindingKind::GlobalStackOverflow { capacity: 8 })));
        assert!(!f.any(|k| matches!(k, FindingKind::PopWithoutPush)));
        assert!(!f.any(|k| matches!(k, FindingKind::UnpoppedGlobalState { .. })));
    }

    #[test]
    fn logical_maximum_unsigned_when_minimum_non_negative() {
        let g = Globals {
            logical_minimum: 0,
            logical_maximum_signed: -1,
            logical_maximum_unsigned: 0xFF,
            ..Globals::INITIAL
        };
        assert_eq!(g.logical_maximum(), 255);
        let h = Globals {
            logical_minimum: -127,
            logical_maximum_signed: 127,
            logical_maximum_unsigned: 127,
            ..Globals::INITIAL
        };
        assert_eq!(h.logical_maximum(), 127);
    }
}
