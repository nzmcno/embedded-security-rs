//! Bounded HID report descriptor item tokenizer (HID 1.11 §5.8, §6.2.2.1–§6.2.2.3).
//!
//! Short item prefix byte: bits 1..0 `bSize` (0, 1, 2, 3 → 0, 1, 2, 4 data
//! bytes), bits 3..2 `bType` (0 Main, 1 Global, 2 Local, 3 Reserved), bits
//! 7..4 `bTag`. Data is little-endian. A long item has prefix 0xFE followed by
//! `bDataSize`, `bLongItemTag` and `bDataSize` data bytes.

use core::iter::FusedIterator;

use crate::error::Error;

/// Prefix byte of a long item (HID 1.11 §6.2.2.3).
pub const LONG_ITEM_PREFIX: u8 = 0xFE;

/// Item type, prefix bits 3..2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemType {
    /// 0: main items.
    Main,
    /// 1: global items.
    Global,
    /// 2: local items.
    Local,
    /// 3: reserved (except the long-item prefix 0xFE).
    Reserved,
}

/// Main item tags (HID 1.11 §6.2.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MainTag {
    /// 0x8 Input.
    Input,
    /// 0x9 Output.
    Output,
    /// 0xB Feature.
    Feature,
    /// 0xA Collection.
    Collection,
    /// 0xC End Collection.
    EndCollection,
    /// Reserved tag value, preserved.
    Reserved(u8),
}

impl From<u8> for MainTag {
    fn from(tag: u8) -> Self {
        match tag {
            0x8 => Self::Input,
            0x9 => Self::Output,
            0xB => Self::Feature,
            0xA => Self::Collection,
            0xC => Self::EndCollection,
            other => Self::Reserved(other),
        }
    }
}

/// Global item tags (HID 1.11 §6.2.2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GlobalTag {
    /// 0x0 Usage Page.
    UsagePage,
    /// 0x1 Logical Minimum.
    LogicalMinimum,
    /// 0x2 Logical Maximum.
    LogicalMaximum,
    /// 0x3 Physical Minimum.
    PhysicalMinimum,
    /// 0x4 Physical Maximum.
    PhysicalMaximum,
    /// 0x5 Unit Exponent.
    UnitExponent,
    /// 0x6 Unit.
    Unit,
    /// 0x7 Report Size (bits per field).
    ReportSize,
    /// 0x8 Report ID.
    ReportId,
    /// 0x9 Report Count (number of fields).
    ReportCount,
    /// 0xA Push.
    Push,
    /// 0xB Pop.
    Pop,
    /// Reserved tag value, preserved.
    Reserved(u8),
}

impl From<u8> for GlobalTag {
    fn from(tag: u8) -> Self {
        match tag {
            0x0 => Self::UsagePage,
            0x1 => Self::LogicalMinimum,
            0x2 => Self::LogicalMaximum,
            0x3 => Self::PhysicalMinimum,
            0x4 => Self::PhysicalMaximum,
            0x5 => Self::UnitExponent,
            0x6 => Self::Unit,
            0x7 => Self::ReportSize,
            0x8 => Self::ReportId,
            0x9 => Self::ReportCount,
            0xA => Self::Push,
            0xB => Self::Pop,
            other => Self::Reserved(other),
        }
    }
}

/// Local item tags (HID 1.11 §6.2.2.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LocalTag {
    /// 0x0 Usage.
    Usage,
    /// 0x1 Usage Minimum.
    UsageMinimum,
    /// 0x2 Usage Maximum.
    UsageMaximum,
    /// 0x3 Designator Index.
    DesignatorIndex,
    /// 0x4 Designator Minimum.
    DesignatorMinimum,
    /// 0x5 Designator Maximum.
    DesignatorMaximum,
    /// 0x7 String Index.
    StringIndex,
    /// 0x8 String Minimum.
    StringMinimum,
    /// 0x9 String Maximum.
    StringMaximum,
    /// 0xA Delimiter.
    Delimiter,
    /// Reserved tag value (0x6, 0xB–0xF), preserved.
    Reserved(u8),
}

impl From<u8> for LocalTag {
    fn from(tag: u8) -> Self {
        match tag {
            0x0 => Self::Usage,
            0x1 => Self::UsageMinimum,
            0x2 => Self::UsageMaximum,
            0x3 => Self::DesignatorIndex,
            0x4 => Self::DesignatorMinimum,
            0x5 => Self::DesignatorMaximum,
            0x7 => Self::StringIndex,
            0x8 => Self::StringMinimum,
            0x9 => Self::StringMaximum,
            0xA => Self::Delimiter,
            other => Self::Reserved(other),
        }
    }
}

/// Decoded type and tag of a short item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ItemKind {
    /// Main item.
    Main(MainTag),
    /// Global item.
    Global(GlobalTag),
    /// Local item.
    Local(LocalTag),
    /// Reserved item type 3 with this tag.
    Reserved(u8),
}

/// A short item borrowed from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShortItem<'a> {
    offset: usize,
    prefix: u8,
    data: &'a [u8],
}

impl<'a> ShortItem<'a> {
    /// Byte offset of the prefix in the descriptor.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// The raw prefix byte.
    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// `bTag`, prefix bits 7..4.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        self.prefix >> 4
    }

    /// `bType`, prefix bits 3..2.
    #[must_use]
    pub const fn item_type(&self) -> ItemType {
        match (self.prefix >> 2) & 0x03 {
            0 => ItemType::Main,
            1 => ItemType::Global,
            2 => ItemType::Local,
            _ => ItemType::Reserved,
        }
    }

    /// Decoded type and tag.
    #[must_use]
    pub fn kind(&self) -> ItemKind {
        let tag = self.tag();
        match self.item_type() {
            ItemType::Main => ItemKind::Main(MainTag::from(tag)),
            ItemType::Global => ItemKind::Global(GlobalTag::from(tag)),
            ItemType::Local => ItemKind::Local(LocalTag::from(tag)),
            ItemType::Reserved => ItemKind::Reserved(tag),
        }
    }

    /// Data bytes (0, 1, 2 or 4).
    #[must_use]
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Data as an unsigned little-endian value, zero-extended (0 if no data).
    #[must_use]
    pub fn unsigned(&self) -> u32 {
        match *self.data {
            [a] => u32::from(a),
            [a, b] => u32::from(u16::from_le_bytes([a, b])),
            [a, b, c, d] => u32::from_le_bytes([a, b, c, d]),
            _ => 0,
        }
    }

    /// Data as a two's-complement little-endian value, sign-extended from its
    /// encoded width (0 if no data). Used for Logical/Physical Minimum and
    /// Maximum and Unit Exponent (HID 1.11 §6.2.2.7).
    #[must_use]
    pub fn signed(&self) -> i32 {
        match *self.data {
            [a] => i32::from(i8::from_le_bytes([a])),
            [a, b] => i32::from(i16::from_le_bytes([a, b])),
            [a, b, c, d] => i32::from_le_bytes([a, b, c, d]),
            _ => 0,
        }
    }
}

/// A long item (reserved by HID 1.11 for future use); its data is not interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LongItem<'a> {
    offset: usize,
    long_tag: u8,
    data: &'a [u8],
}

impl<'a> LongItem<'a> {
    /// Byte offset of the 0xFE prefix.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// `bLongItemTag`.
    #[must_use]
    pub const fn long_tag(&self) -> u8 {
        self.long_tag
    }

    /// Data bytes (`bDataSize` of them).
    #[must_use]
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }
}

/// One item of a report descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Item<'a> {
    /// Short item.
    Short(ShortItem<'a>),
    /// Long item.
    Long(LongItem<'a>),
}

impl Item<'_> {
    /// Byte offset of the item prefix.
    #[must_use]
    pub const fn offset(&self) -> usize {
        match self {
            Self::Short(s) => s.offset,
            Self::Long(l) => l.offset,
        }
    }
}

/// Lazy, fused tokenizer over a report descriptor.
///
/// Each item advances at least one byte, so at most `input.len()` items are
/// produced. After the first [`Error`] the iterator returns `None`.
#[derive(Debug, Clone)]
pub struct Items<'a> {
    input: &'a [u8],
    offset: usize,
    done: bool,
}

impl<'a> Items<'a> {
    /// Tokenize `input` from offset 0.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            offset: 0,
            done: false,
        }
    }

    /// Offset of the next item.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    fn fail(&mut self, offset: usize, needed: usize, available: usize) -> Option<Result<Item<'a>, Error>> {
        self.done = true;
        Some(Err(Error::Truncated {
            offset,
            needed,
            available,
        }))
    }
}

/// Tokenize `descriptor`. See [`Items`].
#[must_use]
pub const fn items(descriptor: &[u8]) -> Items<'_> {
    Items::new(descriptor)
}

impl<'a> Iterator for Items<'a> {
    type Item = Result<Item<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let offset = self.offset;
        let Some(rest) = self.input.get(offset..) else {
            self.done = true;
            return None;
        };
        let Some(&prefix) = rest.first() else {
            self.done = true;
            return None;
        };

        if prefix == LONG_ITEM_PREFIX {
            let (Some(&size), Some(&long_tag)) = (rest.get(1), rest.get(2)) else {
                return self.fail(offset, 3, rest.len());
            };
            let total = 3 + usize::from(size);
            let Some(data) = rest.get(3..total) else {
                return self.fail(offset, total, rest.len());
            };
            self.offset = offset.saturating_add(total);
            return Some(Ok(Item::Long(LongItem {
                offset,
                long_tag,
                data,
            })));
        }

        let size = match prefix & 0x03 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        let total = 1 + size;
        let Some(data) = rest.get(1..total) else {
            return self.fail(offset, total, rest.len());
        };
        self.offset = offset.saturating_add(total);
        Some(Ok(Item::Short(ShortItem {
            offset,
            prefix,
            data,
        })))
    }
}

impl FusedIterator for Items<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    fn short(bytes: &[u8]) -> ShortItem<'_> {
        match items(bytes).next() {
            Some(Ok(Item::Short(s))) => s,
            other => panic!("expected short item, got {other:?}"),
        }
    }

    #[test]
    fn decodes_prefix_fields() {
        // 0x05 = 0000_01_01: tag 0, Global, 1 data byte → Usage Page.
        let s = short(&[0x05, 0x01]);
        assert_eq!(s.tag(), 0);
        assert_eq!(s.item_type(), ItemType::Global);
        assert_eq!(s.kind(), ItemKind::Global(GlobalTag::UsagePage));
        assert_eq!(s.unsigned(), 1);
        // 0xA1 = 1010_00_01: tag 0xA, Main → Collection.
        assert_eq!(short(&[0xA1, 0x01]).kind(), ItemKind::Main(MainTag::Collection));
        // 0x09 = 0000_10_01: tag 0, Local → Usage.
        assert_eq!(short(&[0x09, 0x06]).kind(), ItemKind::Local(LocalTag::Usage));
        // 0xC0 = 1100_00_00: End Collection, no data.
        let end = short(&[0xC0]);
        assert_eq!(end.kind(), ItemKind::Main(MainTag::EndCollection));
        assert!(end.data().is_empty());
        assert_eq!(end.unsigned(), 0);
    }

    #[test]
    fn size_code_three_means_four_bytes() {
        // 0x27 = 0010_01_11: Logical Maximum with 4 data bytes.
        let s = short(&[0x27, 0xFF, 0xFF, 0x00, 0x00]);
        assert_eq!(s.data().len(), 4);
        assert_eq!(s.unsigned(), 0x0000_FFFF);
        assert_eq!(s.signed(), 0x0000_FFFF);
    }

    #[test]
    fn signed_extension_by_width() {
        assert_eq!(short(&[0x15, 0x81]).signed(), -127);
        assert_eq!(short(&[0x15, 0x81]).unsigned(), 0x81);
        assert_eq!(short(&[0x16, 0x00, 0x80]).signed(), -32768);
        assert_eq!(short(&[0x17, 0xFF, 0xFF, 0xFF, 0xFF]).signed(), -1);
        assert_eq!(short(&[0x17, 0xFF, 0xFF, 0xFF, 0xFF]).unsigned(), u32::MAX);
        assert_eq!(short(&[0x14]).signed(), 0);
    }

    #[test]
    fn reserved_tags_and_types_are_preserved() {
        assert_eq!(short(&[0xD0]).kind(), ItemKind::Main(MainTag::Reserved(0xD)));
        assert_eq!(short(&[0xC4]).kind(), ItemKind::Global(GlobalTag::Reserved(0xC)));
        assert_eq!(short(&[0x68]).kind(), ItemKind::Local(LocalTag::Reserved(0x6)));
        // 0x0C = 0000_11_00: reserved item type.
        assert_eq!(short(&[0x0C]).kind(), ItemKind::Reserved(0));
        assert_eq!(short(&[0x0C]).item_type(), ItemType::Reserved);
    }

    #[test]
    fn truncated_short_item() {
        // Size code 3 (4 bytes) but only 1 data byte follows.
        let mut it = items(&[0x07, 0x01]);
        assert_eq!(
            it.next(),
            Some(Err(Error::Truncated {
                offset: 0,
                needed: 5,
                available: 2
            }))
        );
        assert_eq!(it.next(), None);
    }

    #[test]
    fn long_item_is_skipped_with_length_checks() {
        // Long item: size 2, tag 0x10, data AA BB; then End Collection.
        let bytes = [0xFE, 0x02, 0x10, 0xAA, 0xBB, 0xC0];
        let mut it = items(&bytes);
        match it.next() {
            Some(Ok(Item::Long(l))) => {
                assert_eq!(l.offset(), 0);
                assert_eq!(l.long_tag(), 0x10);
                assert_eq!(l.data(), &[0xAA, 0xBB]);
            }
            other => panic!("expected long item, got {other:?}"),
        }
        assert_eq!(it.next().map(|r| r.map(|i| i.offset())), Some(Ok(5)));
        assert_eq!(it.next(), None);
    }

    #[test]
    fn long_item_truncations() {
        assert_eq!(
            items(&[0xFE, 0x05]).next(),
            Some(Err(Error::Truncated {
                offset: 0,
                needed: 3,
                available: 2
            }))
        );
        assert_eq!(
            items(&[0xFE, 0x05, 0x10, 0xAA]).next(),
            Some(Err(Error::Truncated {
                offset: 0,
                needed: 8,
                available: 4
            }))
        );
    }

    #[test]
    fn empty_input() {
        assert_eq!(items(&[]).next(), None);
    }
}
