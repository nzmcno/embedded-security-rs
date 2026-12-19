//! Policy evaluation of a parsed partition table.

use crate::entry::{PartitionEntry, SECTOR_ALIGN};
use crate::finding::Finding;
use crate::table::{Md5Status, PartitionTable};
use crate::types::{AppSubtype, DataSubtype, PartitionType, Subtype, OTA_APP_SLOTS};

/// Default flash offset of the partition table (`CONFIG_PARTITION_TABLE_OFFSET`).
pub const DEFAULT_TABLE_OFFSET: u32 = 0x8000;
/// Flash sector reserved for the partition table.
pub const TABLE_SECTOR_LEN: u32 = 0x1000;
/// Expected size of the otadata partition.
pub const OTADATA_SIZE: u32 = 0x2000;

/// Caller policy for [`inspect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct InspectPolicy {
    /// Flash size in bytes; `None` skips the "exceeds flash" check.
    pub flash_size: Option<u32>,
    /// Flash offset of the partition table. Partitions (other than `bootloader` and
    /// `partition_table` entries) must start at or after `table_offset + 0x1000`.
    pub table_offset: u32,
    /// Report [`Finding::Md5Missing`] when the table has no MD5 record.
    pub require_md5: bool,
}

impl InspectPolicy {
    /// Defaults: unknown flash size, table at 0x8000, MD5 not required.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            flash_size: None,
            table_offset: DEFAULT_TABLE_OFFSET,
            require_md5: false,
        }
    }

    /// Sets the flash size in bytes.
    #[must_use]
    pub const fn with_flash_size(mut self, bytes: u32) -> Self {
        self.flash_size = Some(bytes);
        self
    }

    /// Sets the partition table offset.
    #[must_use]
    pub const fn with_table_offset(mut self, offset: u32) -> Self {
        self.table_offset = offset;
        self
    }

    /// Sets whether an MD5 record is required.
    #[must_use]
    pub const fn with_required_md5(mut self, required: bool) -> Self {
        self.require_md5 = required;
        self
    }
}

impl Default for InspectPolicy {
    fn default() -> Self {
        Self::new()
    }
}

struct Emitter<F: FnMut(Finding)> {
    sink: F,
    count: usize,
}

impl<F: FnMut(Finding)> Emitter<F> {
    fn emit(&mut self, finding: Finding) {
        self.count = self.count.saturating_add(1);
        (self.sink)(finding);
    }
}

/// Evaluates `table` against `policy` and passes every finding to `sink`.
///
/// `md5` is the result of `PartitionTable::verify_md5` (feature `md5`),
/// [`PartitionTable::check_md5_with`] or [`PartitionTable::unchecked_md5_status`].
/// Returns the number of findings emitted. Work is bounded by at most 95 entries
/// (O(n²) pair checks, at most 4465 pairs).
pub fn inspect<F: FnMut(Finding)>(
    table: &PartitionTable<'_>,
    policy: &InspectPolicy,
    md5: Md5Status,
    sink: F,
) -> usize {
    let mut out = Emitter { sink, count: 0 };
    for e in table.entries() {
        check_entry(&e, policy, &mut out);
    }
    check_pairs(table, &mut out);
    check_layout(table, &mut out);
    check_md5(table, policy, md5, &mut out);
    out.count
}

fn check_entry<F: FnMut(Finding)>(e: &PartitionEntry, policy: &InspectPolicy, out: &mut Emitter<F>) {
    let slot = e.slot;
    match e.ptype {
        PartitionType::Unknown(raw) => out.emit(Finding::UnknownType { slot, raw }),
        _ => {
            if e.subtype.is_unknown() {
                out.emit(Finding::UnknownSubtype { slot, raw: e.subtype.to_raw() });
            }
        }
    }

    let required = e.required_offset_alignment();
    if e.offset % required != 0 {
        out.emit(Finding::OffsetMisaligned { slot, offset: e.offset, required });
    }
    if e.size == 0 {
        out.emit(Finding::ZeroSize { slot });
    } else if e.ptype == PartitionType::App && e.size % SECTOR_ALIGN != 0 {
        out.emit(Finding::AppSizeMisaligned { slot, size: e.size });
    }

    if let Some(flash_size) = policy.flash_size {
        if e.end() > u64::from(flash_size) {
            out.emit(Finding::ExceedsFlash { slot, end: e.end(), flash_size });
        }
    }

    let reserved = !matches!(e.ptype, PartitionType::Bootloader | PartitionType::PartitionTable);
    let reserved_end = u64::from(policy.table_offset) + u64::from(TABLE_SECTOR_LEN);
    if reserved && u64::from(e.offset) < reserved_end {
        out.emit(Finding::OverlapsReservedRegion { slot, offset: e.offset, reserved_end });
    }

    match e.label.as_str() {
        Err(error) => out.emit(Finding::LabelInvalid { slot, error }),
        Ok(_) => {
            if !e.label.is_nul_terminated() {
                out.emit(Finding::LabelNotNulTerminated { slot });
            }
        }
    }

    if e.subtype == Subtype::Data(DataSubtype::NvsKeys) && !e.is_encrypted() {
        out.emit(Finding::NvsKeysNotFlaggedEncrypted { slot });
    }
    if e.is_readonly() && !readonly_allowed(e) {
        out.emit(Finding::ReadOnlyNotAllowed { slot });
    }
    if e.unknown_flags() != 0 {
        out.emit(Finding::UnknownFlags { slot, bits: e.unknown_flags() });
    }
    if e.subtype == Subtype::Data(DataSubtype::Ota) && e.size != OTADATA_SIZE {
        out.emit(Finding::OtadataSizeUnexpected { slot, size: e.size });
    }
}

/// ESP-IDF supports `readonly` only for data partitions other than `ota` and `coredump`.
fn readonly_allowed(e: &PartitionEntry) -> bool {
    matches!(e.subtype, Subtype::Data(_))
        && !matches!(
            e.subtype,
            Subtype::Data(DataSubtype::Ota) | Subtype::Data(DataSubtype::Coredump)
        )
}

fn check_pairs<F: FnMut(Finding)>(table: &PartitionTable<'_>, out: &mut Emitter<F>) {
    for (i, a) in table.entries().enumerate() {
        for b in table.entries().skip(i.saturating_add(1)) {
            if a.overlaps(&b) {
                out.emit(Finding::Overlap { first: a.slot, second: b.slot });
            }
            let name_a = a.label.name_bytes();
            if !name_a.is_empty() && name_a == b.label.name_bytes() {
                out.emit(Finding::DuplicateLabel { first: a.slot, second: b.slot });
            }
        }
    }
}

fn check_layout<F: FnMut(Finding)>(table: &PartitionTable<'_>, out: &mut Emitter<F>) {
    let mut any_app = false;
    let mut first_factory: Option<u8> = None;
    let mut first_otadata: Option<u8> = None;
    let mut first_ota_app: Option<u8> = None;
    let mut ota_slots: [Option<u8>; OTA_APP_SLOTS as usize] = [None; OTA_APP_SLOTS as usize];

    for e in table.entries() {
        if e.ptype == PartitionType::App {
            any_app = true;
        }
        match e.subtype {
            Subtype::App(AppSubtype::Factory) => match first_factory {
                Some(first) => out.emit(Finding::MultipleFactory { first, second: e.slot }),
                None => first_factory = Some(e.slot),
            },
            Subtype::App(AppSubtype::Ota(n)) => {
                if first_ota_app.is_none() {
                    first_ota_app = Some(e.slot);
                }
                if let Some(seen) = ota_slots.get_mut(usize::from(n)) {
                    match *seen {
                        Some(first) => out.emit(Finding::DuplicateOtaSlot {
                            first,
                            second: e.slot,
                            ota: n,
                        }),
                        None => *seen = Some(e.slot),
                    }
                }
            }
            Subtype::Data(DataSubtype::Ota) => match first_otadata {
                Some(first) => out.emit(Finding::MultipleOtadata { first, second: e.slot }),
                None => first_otadata = Some(e.slot),
            },
            _ => {}
        }
    }

    if !any_app {
        out.emit(Finding::NoBootableApp);
    }
    if let (Some(slot), None) = (first_ota_app, first_otadata) {
        out.emit(Finding::OtaAppWithoutOtadata { slot });
    }
}

fn check_md5<F: FnMut(Finding)>(
    table: &PartitionTable<'_>,
    policy: &InspectPolicy,
    md5: Md5Status,
    out: &mut Emitter<F>,
) {
    match md5 {
        Md5Status::NotPresent => {
            if policy.require_md5 {
                out.emit(Finding::Md5Missing);
            }
        }
        Md5Status::NotChecked => out.emit(Finding::Md5NotChecked),
        Md5Status::Mismatch => out.emit(Finding::Md5Mismatch),
        Md5Status::Match => {}
    }
    if !table.md5_padding_ok() {
        out.emit(Finding::Md5PaddingInvalid);
    }
    if table.entries_after_md5() > 0 {
        let count = u8::try_from(table.entries_after_md5()).unwrap_or(u8::MAX);
        out.emit(Finding::EntriesAfterMd5 { count });
    }
}
