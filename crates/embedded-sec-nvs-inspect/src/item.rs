//! Item headers: the metadata of a written entry, never its value.
//!
//! Entry layout (ESP-IDF "Non-Volatile Storage Library" > Internals > Structure of Entry):
//!
//! ```text
//! offset size field
//!      0    1 namespace index
//!      1    1 type
//!      2    1 span (entries used, including this one)
//!      3    1 chunk index (0xFF unless blob data)
//!      4    4 CRC32 (u32 LE) over bytes 0..4 and 8..32
//!      8   16 key, NUL-terminated, at most 15 characters
//!     24    8 data: primitive value (0xFF padded), or
//!               variable length: size u16, reserved u16, data CRC32 u32, or
//!               blob index:      total size u32, chunk count u8, chunk start u8, reserved u16
//! ```

use core::fmt;

use crate::bytes::{array_at, u16_le_at, u32_le_at};
use crate::crc::{crc32_le, nvs_crc32, NVS_CRC_SEED};
use crate::key::{KeyIssue, KeyName, KEY_FIELD_LEN};
use crate::page::{EntryState, Page, ENTRY_COUNT, ENTRY_SIZE};

/// Chunk index value meaning "not a blob data chunk".
pub const CHUNK_ANY: u8 = 0xFF;

/// Largest blob size ESP-IDF accepts in a blob index:
/// (255 / 2) chunks x (126 - 1) entries x 32 bytes = 127 x 125 x 32 = 508 000.
pub const MAX_BLOB_SIZE: u32 = 127 * 125 * 32;

/// Page and entry index of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ItemLocation {
    /// Page number within the partition.
    pub page: u32,
    /// Entry index within the page (0..126).
    pub entry: u8,
}

impl ItemLocation {
    /// Creates a location.
    #[must_use]
    pub const fn new(page: u32, entry: u8) -> Self {
        Self { page, entry }
    }
}

impl fmt::Display for ItemLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "page {} entry {}", self.page, self.entry)
    }
}

/// Item type byte (`ItemType` in ESP-IDF `nvs_handle.hpp`, `nvs_type_t` in `nvs.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ItemType {
    /// 0x01
    U8,
    /// 0x11
    I8,
    /// 0x02
    U16,
    /// 0x12
    I16,
    /// 0x04
    U32,
    /// 0x14
    I32,
    /// 0x08
    U64,
    /// 0x18
    I64,
    /// 0x24 (first released in ESP-IDF v6.1; v6.0.3 and v5.5.7 treat it as invalid)
    Float,
    /// 0x28 (first released in ESP-IDF v6.1; v6.0.3 and v5.5.7 treat it as invalid)
    Double,
    /// 0x21: NUL-terminated string (variable length, single page).
    Str,
    /// 0x41: legacy format-1 blob (variable length, single page).
    BlobV1,
    /// 0x42: one chunk of a format-2 blob (variable length).
    BlobData,
    /// 0x48: format-2 blob index (size and chunk accounting).
    BlobIndex,
    /// Any other value (including 0xFF, `NVS_TYPE_ANY`, which is never stored).
    Unknown(u8),
}

impl ItemType {
    /// Decodes a type byte.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0x01 => Self::U8,
            0x11 => Self::I8,
            0x02 => Self::U16,
            0x12 => Self::I16,
            0x04 => Self::U32,
            0x14 => Self::I32,
            0x08 => Self::U64,
            0x18 => Self::I64,
            0x24 => Self::Float,
            0x28 => Self::Double,
            0x21 => Self::Str,
            0x41 => Self::BlobV1,
            0x42 => Self::BlobData,
            0x48 => Self::BlobIndex,
            other => Self::Unknown(other),
        }
    }

    /// Raw type byte. `Unknown(x)` returns `x` (which may alias a known code if the
    /// value was constructed by hand rather than by [`from_raw`](Self::from_raw)).
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        match self {
            Self::U8 => 0x01,
            Self::I8 => 0x11,
            Self::U16 => 0x02,
            Self::I16 => 0x12,
            Self::U32 => 0x04,
            Self::I32 => 0x14,
            Self::U64 => 0x08,
            Self::I64 => 0x18,
            Self::Float => 0x24,
            Self::Double => 0x28,
            Self::Str => 0x21,
            Self::BlobV1 => 0x41,
            Self::BlobData => 0x42,
            Self::BlobIndex => 0x48,
            Self::Unknown(raw) => raw,
        }
    }

    /// Value width in bytes for primitive types.
    #[must_use]
    pub const fn fixed_width(self) -> Option<u8> {
        match self {
            Self::U8 | Self::I8 => Some(1),
            Self::U16 | Self::I16 => Some(2),
            Self::U32 | Self::I32 | Self::Float => Some(4),
            Self::U64 | Self::I64 | Self::Double => Some(8),
            _ => None,
        }
    }

    /// `true` for string, legacy blob and blob data (payload in following entries).
    #[must_use]
    pub const fn is_variable_length(self) -> bool {
        matches!(self, Self::Str | Self::BlobV1 | Self::BlobData)
    }

    /// Short lowercase name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::I8 => "i8",
            Self::U16 => "u16",
            Self::I16 => "i16",
            Self::U32 => "u32",
            Self::I32 => "i32",
            Self::U64 => "u64",
            Self::I64 => "i64",
            Self::Float => "float",
            Self::Double => "double",
            Self::Str => "str",
            Self::BlobV1 => "blob_v1",
            Self::BlobData => "blob_data",
            Self::BlobIndex => "blob_index",
            Self::Unknown(_) => "unknown",
        }
    }
}

impl fmt::Display for ItemType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(raw) => write!(f, "unknown(0x{raw:02x})"),
            other => f.write_str(other.name()),
        }
    }
}

/// Size information about an item's value. Never contains value bytes.
///
/// Sizes are metadata but can reveal the length of a secret (e.g. a passphrase).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValueShape {
    /// Fixed-width primitive stored inline.
    Primitive {
        /// Width in bytes.
        width: u8,
    },
    /// String, legacy blob or blob data chunk stored in the following entries.
    Variable {
        /// Payload size in bytes (strings include the NUL terminator).
        size: u16,
        /// Result of the payload CRC check; `None` when not checked because the
        /// header is inconsistent.
        data_crc_ok: Option<bool>,
    },
    /// Format-2 blob index.
    BlobIndex {
        /// Total blob size in bytes.
        total_size: u32,
        /// Number of data chunks.
        chunk_count: u8,
        /// Chunk index of the first chunk (0x00 or 0x80 version offset).
        chunk_start: u8,
    },
    /// Unknown type; layout not interpreted.
    Unknown,
}

/// Why ESP-IDF's `Item::checkHeaderConsistency` (or its span check) would reject a
/// CRC-valid header. ESP-IDF erases such entries when loading the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HeaderIssue {
    /// Type byte is not a known item type.
    UnknownType,
    /// Primitive or blob index with span other than 1.
    SpanInvalid,
    /// Blob index with chunk index other than 0xFF, or blob data with 0xFF.
    ChunkIndexInvalid,
    /// Blob index total size above [`MAX_BLOB_SIZE`].
    BlobIndexSizeTooLarge,
    /// Variable-length size exceeds the space left on the page.
    SizeExceedsPage,
    /// Span exceeds the entries left on the page.
    SpanOverflow,
    /// Span does not equal `ceil(size / 32) + 1`.
    SpanSizeMismatch,
    /// Not every entry covered by the span is marked written.
    SpanNotWritten,
}

impl fmt::Display for HeaderIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownType => "unknown item type",
            Self::SpanInvalid => "span must be 1 for this type",
            Self::ChunkIndexInvalid => "chunk index invalid for this type",
            Self::BlobIndexSizeTooLarge => "blob index size above maximum",
            Self::SizeExceedsPage => "data size exceeds the page",
            Self::SpanOverflow => "span exceeds the page",
            Self::SpanSizeMismatch => "span does not match data size",
            Self::SpanNotWritten => "span entries not all marked written",
        })
    }
}

/// Metadata of a written entry whose header CRC verified.
///
/// Holds no value bytes. The only value ever decoded is the namespace index stored in a
/// namespace-table entry (namespace 0, type u8), see
/// [`namespace_definition`](Self::namespace_definition). `Debug` therefore prints only
/// metadata; the key name is printed in full (use [`KeyName::display`] to redact).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Item {
    location: ItemLocation,
    namespace: u8,
    item_type: ItemType,
    span: u8,
    chunk_index: u8,
    key: KeyName,
    key_issue: Option<KeyIssue>,
    shape: ValueShape,
    issue: Option<HeaderIssue>,
    namespace_definition: Option<u8>,
}

impl Item {
    /// Location of the item's head entry.
    #[must_use]
    pub const fn location(&self) -> ItemLocation {
        self.location
    }

    /// Namespace index (0 = namespace table).
    #[must_use]
    pub const fn namespace(&self) -> u8 {
        self.namespace
    }

    /// Item type.
    #[must_use]
    pub const fn item_type(&self) -> ItemType {
        self.item_type
    }

    /// Span field as stored.
    #[must_use]
    pub const fn span(&self) -> u8 {
        self.span
    }

    /// Chunk index field as stored.
    #[must_use]
    pub const fn chunk_index(&self) -> u8 {
        self.chunk_index
    }

    /// Key name (metadata; may itself be sensitive).
    #[must_use]
    pub const fn key(&self) -> KeyName {
        self.key
    }

    /// Key-field problem, if any.
    #[must_use]
    pub const fn key_issue(&self) -> Option<KeyIssue> {
        self.key_issue
    }

    /// Size information.
    #[must_use]
    pub const fn shape(&self) -> ValueShape {
        self.shape
    }

    /// Consistency problem that would make ESP-IDF erase the entry.
    #[must_use]
    pub const fn issue(&self) -> Option<HeaderIssue> {
        self.issue
    }

    /// `true` when ESP-IDF would accept the header (no [`HeaderIssue`]).
    #[must_use]
    pub const fn is_consistent(&self) -> bool {
        self.issue.is_none()
    }

    /// For a consistent namespace-table entry (namespace 0, type u8): the namespace
    /// index this key names. `None` for every other item.
    #[must_use]
    pub const fn namespace_definition(&self) -> Option<u8> {
        self.namespace_definition
    }

    /// Entries this record occupies when iterating: the span for consistent items,
    /// otherwise 1. The other entries an inconsistent header claims are yielded one by
    /// one, written ones as [`EntryRecord::Withheld`](crate::EntryRecord::Withheld).
    #[must_use]
    pub fn entries_used(&self) -> usize {
        if self.is_consistent() {
            usize::from(self.span).max(1)
        } else {
            1
        }
    }
}

/// The raw entry at `index`, only when its header CRC verifies.
fn verified_raw<'a>(page: &Page<'a>, index: usize) -> Option<&'a [u8; ENTRY_SIZE]> {
    let entry: &'a [u8; ENTRY_SIZE] = page.entry_raw(index)?;
    let raw: &[u8] = entry;
    let stored_crc = u32_le_at(raw, 4)?;
    let computed_crc = crc32_le(crc32_le(NVS_CRC_SEED, raw.get(0..4)?), raw.get(8..ENTRY_SIZE)?);
    (stored_crc == computed_crc).then_some(entry)
}

/// Entries a header lays claim to, itself included: its span field or, for
/// variable-length types, the span its size field implies when that is larger.
fn claimed_entries(item_type: ItemType, span: u8, size: u16) -> usize {
    let by_span = usize::from(span).max(1);
    if item_type.is_variable_length() {
        by_span.max(usize::from(size).div_ceil(ENTRY_SIZE).saturating_add(1))
    } else {
        by_span
    }
}

/// Exclusive end index of the entries claimed by the entry at `index`, clamped to the
/// page. `None` when its header CRC fails. The bytes are not decoded into an [`Item`],
/// so this is safe to call on entries that may be part of a value.
pub(crate) fn claimed_end(page: &Page<'_>, index: usize) -> Option<usize> {
    let raw: &[u8] = verified_raw(page, index)?;
    let [_, type_raw, span, _] = array_at::<4>(raw, 0)?;
    let size = u16_le_at(raw, 24)?;
    let claimed = claimed_entries(ItemType::from_raw(type_raw), span, size);
    Some(index.saturating_add(claimed).min(ENTRY_COUNT))
}

/// Decodes the written entry at `index`. Returns `None` when its header CRC fails, so
/// nothing derived from unverified bytes escapes.
///
/// Must not be called on an entry claimed by an inconsistent header (see
/// [`Entries`](crate::Entries)): its bytes may be part of a value.
pub(crate) fn decode_written(page: &Page<'_>, index: usize) -> Option<Item> {
    let raw: &[u8] = verified_raw(page, index)?;
    let entry = u8::try_from(index).ok()?;
    let [namespace, type_raw, span, chunk_index] = array_at::<4>(raw, 0)?;
    let key_field: [u8; KEY_FIELD_LEN] = array_at(raw, 8)?;
    let data: [u8; 8] = array_at(raw, 24)?;
    let item_type = ItemType::from_raw(type_raw);
    let (key, key_issue) = KeyName::from_field(&key_field);
    let mut shape = shape_of(item_type, &data);
    let mut issue = consistency(item_type, span, chunk_index, shape, index);

    if issue.is_none() && item_type.is_variable_length() {
        let last = index.saturating_add(usize::from(span));
        let all_written = (index.saturating_add(1)..last)
            .all(|j| page.entry_state(j) == Some(EntryState::Written));
        if !all_written {
            issue = Some(HeaderIssue::SpanNotWritten);
        } else if let ValueShape::Variable { size, .. } = shape {
            let stored_data_crc = u32_le_at(&data, 4)?;
            let data_crc_ok = page
                .payload(index.saturating_add(1), usize::from(size))
                .map(|payload| nvs_crc32(payload) == stored_data_crc);
            shape = ValueShape::Variable { size, data_crc_ok };
        }
    }

    let namespace_definition = if namespace == 0 && item_type == ItemType::U8 && issue.is_none() {
        data.first().copied()
    } else {
        None
    };

    Some(Item {
        location: ItemLocation::new(page.index(), entry),
        namespace,
        item_type,
        span,
        chunk_index,
        key,
        key_issue,
        shape,
        issue,
        namespace_definition,
    })
}

fn shape_of(item_type: ItemType, data: &[u8; 8]) -> ValueShape {
    if let Some(width) = item_type.fixed_width() {
        return ValueShape::Primitive { width };
    }
    match item_type {
        ItemType::BlobIndex => ValueShape::BlobIndex {
            total_size: u32_le_at(data, 0).unwrap_or(0),
            chunk_count: data.get(4).copied().unwrap_or(0),
            chunk_start: data.get(5).copied().unwrap_or(0),
        },
        ItemType::Str | ItemType::BlobV1 | ItemType::BlobData => ValueShape::Variable {
            size: u16_le_at(data, 0).unwrap_or(0),
            data_crc_ok: None,
        },
        _ => ValueShape::Unknown,
    }
}

/// Mirrors the order of checks in ESP-IDF `Item::checkHeaderConsistency` (after CRC).
fn consistency(
    item_type: ItemType,
    span: u8,
    chunk_index: u8,
    shape: ValueShape,
    index: usize,
) -> Option<HeaderIssue> {
    if item_type.fixed_width().is_some() {
        return (span != 1).then_some(HeaderIssue::SpanInvalid);
    }
    match (item_type, shape) {
        (ItemType::BlobIndex, ValueShape::BlobIndex { total_size, .. }) => {
            if span != 1 {
                Some(HeaderIssue::SpanInvalid)
            } else if chunk_index != CHUNK_ANY {
                Some(HeaderIssue::ChunkIndexInvalid)
            } else if total_size > MAX_BLOB_SIZE {
                Some(HeaderIssue::BlobIndexSizeTooLarge)
            } else {
                None
            }
        }
        (ItemType::Str | ItemType::BlobV1 | ItemType::BlobData, ValueShape::Variable { size, .. }) => {
            if item_type == ItemType::BlobData && chunk_index == CHUNK_ANY {
                return Some(HeaderIssue::ChunkIndexInvalid);
            }
            let remaining = ENTRY_COUNT.saturating_sub(index);
            let max_size = remaining.saturating_sub(1).saturating_mul(ENTRY_SIZE);
            let size = usize::from(size);
            let span = usize::from(span);
            if size > max_size {
                Some(HeaderIssue::SizeExceedsPage)
            } else if span > remaining {
                Some(HeaderIssue::SpanOverflow)
            } else if span != size.div_ceil(ENTRY_SIZE).saturating_add(1) {
                Some(HeaderIssue::SpanSizeMismatch)
            } else {
                None
            }
        }
        _ => Some(HeaderIssue::UnknownType),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_codes_round_trip() {
        for raw in 0..=u8::MAX {
            assert_eq!(ItemType::from_raw(raw).to_raw(), raw);
        }
        assert_eq!(ItemType::from_raw(0x48), ItemType::BlobIndex);
        assert_eq!(ItemType::from_raw(0xFF), ItemType::Unknown(0xFF));
        assert_eq!(std::format!("{}", ItemType::Unknown(0x99)), "unknown(0x99)");
    }

    #[test]
    fn widths() {
        assert_eq!(ItemType::I8.fixed_width(), Some(1));
        assert_eq!(ItemType::Float.fixed_width(), Some(4));
        assert_eq!(ItemType::Double.fixed_width(), Some(8));
        assert_eq!(ItemType::Str.fixed_width(), None);
        assert!(ItemType::BlobData.is_variable_length());
        assert!(!ItemType::BlobIndex.is_variable_length());
    }

    #[test]
    fn max_blob_size_value() {
        assert_eq!(MAX_BLOB_SIZE, 508_000);
    }

    #[test]
    fn claimed_entries_takes_the_larger_of_span_and_size() {
        // The span field counts for every type; 0 still claims the header itself.
        assert_eq!(claimed_entries(ItemType::U8, 0, 0), 1);
        assert_eq!(claimed_entries(ItemType::U8, 3, 0), 3);
        assert_eq!(claimed_entries(ItemType::Unknown(0x99), 7, 0), 7);
        // Size is only meaningful for variable-length types: ceil(64 / 32) + 1 = 3.
        assert_eq!(claimed_entries(ItemType::U8, 1, 64), 1);
        assert_eq!(claimed_entries(ItemType::BlobIndex, 1, 64), 1);
        assert_eq!(claimed_entries(ItemType::Str, 1, 64), 3);
        assert_eq!(claimed_entries(ItemType::Str, 5, 64), 5);
        // ceil(65535 / 32) + 1 = 2049; `claimed_end` clamps to the page.
        assert_eq!(claimed_entries(ItemType::BlobData, 1, u16::MAX), 2049);
    }

    fn var(size: u16) -> ValueShape {
        ValueShape::Variable { size, data_crc_ok: None }
    }

    #[test]
    fn consistency_rules() {
        // Primitives: span must be 1.
        assert_eq!(consistency(ItemType::U8, 1, CHUNK_ANY, ValueShape::Primitive { width: 1 }, 0), None);
        assert_eq!(
            consistency(ItemType::U8, 2, CHUNK_ANY, ValueShape::Primitive { width: 1 }, 0),
            Some(HeaderIssue::SpanInvalid)
        );
        // Blob index.
        let bi = |total| ValueShape::BlobIndex { total_size: total, chunk_count: 1, chunk_start: 0 };
        assert_eq!(consistency(ItemType::BlobIndex, 1, CHUNK_ANY, bi(10), 0), None);
        assert_eq!(consistency(ItemType::BlobIndex, 1, 0, bi(10), 0), Some(HeaderIssue::ChunkIndexInvalid));
        assert_eq!(
            consistency(ItemType::BlobIndex, 1, CHUNK_ANY, bi(MAX_BLOB_SIZE + 1), 0),
            Some(HeaderIssue::BlobIndexSizeTooLarge)
        );
        assert_eq!(consistency(ItemType::BlobIndex, 1, CHUNK_ANY, bi(MAX_BLOB_SIZE), 0), None);
        // Variable: size 10 -> ceil(10/32) + 1 = 2.
        assert_eq!(consistency(ItemType::Str, 2, CHUNK_ANY, var(10), 0), None);
        assert_eq!(consistency(ItemType::Str, 3, CHUNK_ANY, var(10), 0), Some(HeaderIssue::SpanSizeMismatch));
        // Size 0 -> span 1.
        assert_eq!(consistency(ItemType::Str, 1, CHUNK_ANY, var(0), 0), None);
        // Size 32 -> span 2; size 33 -> span 3.
        assert_eq!(consistency(ItemType::BlobV1, 2, CHUNK_ANY, var(32), 0), None);
        assert_eq!(consistency(ItemType::BlobV1, 3, CHUNK_ANY, var(33), 0), None);
        // Blob data must have a real chunk index.
        assert_eq!(consistency(ItemType::BlobData, 2, CHUNK_ANY, var(10), 0), Some(HeaderIssue::ChunkIndexInvalid));
        assert_eq!(consistency(ItemType::BlobData, 2, 0x80, var(10), 0), None);
        // Page boundary: at index 125, remaining = 1, max size = 0.
        assert_eq!(consistency(ItemType::Str, 1, CHUNK_ANY, var(0), 125), None);
        assert_eq!(consistency(ItemType::Str, 2, CHUNK_ANY, var(1), 125), Some(HeaderIssue::SizeExceedsPage));
        // At index 124: remaining 2, max size 32; span 5 > 2.
        assert_eq!(consistency(ItemType::Str, 5, CHUNK_ANY, var(0), 124), Some(HeaderIssue::SpanOverflow));
        // Largest value at index 0: 125 * 32 = 4000 bytes, span 126.
        assert_eq!(consistency(ItemType::Str, 126, CHUNK_ANY, var(4000), 0), None);
        assert_eq!(consistency(ItemType::Str, 126, CHUNK_ANY, var(4001), 0), Some(HeaderIssue::SizeExceedsPage));
        // Unknown types.
        assert_eq!(
            consistency(ItemType::Unknown(0x99), 1, CHUNK_ANY, ValueShape::Unknown, 0),
            Some(HeaderIssue::UnknownType)
        );
    }
}
