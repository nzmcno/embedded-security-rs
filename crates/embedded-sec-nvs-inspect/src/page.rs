//! NVS pages: header, entry state bitmap and the bounded entry iterator.
//!
//! Layout (ESP-IDF "Non-Volatile Storage Library" > Internals > Structure of a Page):
//!
//! ```text
//! offset  size  field
//!      0     4  page state (u32 LE)
//!      4     4  sequence number (u32 LE)
//!      8     1  format version (0xFF = 1, 0xFE = 2)
//!      9    19  reserved (0xFF)
//!     28     4  CRC32 over bytes 4..28 (u32 LE)
//!     32    32  entry state bitmap, 2 bits per entry
//!     64  4032  126 entries x 32 bytes
//! ```

use core::fmt;

use crate::bytes::{array_at, u32_le_at};
use crate::crc::nvs_crc32;
use crate::error::Error;
use crate::item::{claimed_end, decode_written, Item, ItemLocation};

/// Flash sector / NVS page size in bytes.
pub const PAGE_SIZE: usize = 4096;
/// Entry size in bytes.
pub const ENTRY_SIZE: usize = 32;
/// Entries per page.
pub const ENTRY_COUNT: usize = 126;

const HEADER_SIZE: usize = 32;
const BITMAP_OFFSET: usize = 32;
pub(crate) const ENTRIES_OFFSET: usize = 64;

/// Page state word (bits are cleared one by one as the page progresses).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PageState {
    /// `0xFFFFFFFF`: erased; no sequence number.
    Uninitialized,
    /// `0xFFFFFFFE`: accepting writes.
    Active,
    /// `0xFFFFFFFC`: full.
    Full,
    /// `0xFFFFFFF8`: items are being moved out (transient; interrupted garbage collection).
    Freeing,
    /// `0xFFFFFFF0`: marked corrupt by ESP-IDF and kept for diagnostics.
    Corrupt,
    /// `0x00000000`: invalid.
    Invalid,
    /// Any other value.
    Unknown(u32),
}

impl PageState {
    /// Decodes the raw state word.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            0xFFFF_FFFF => Self::Uninitialized,
            0xFFFF_FFFE => Self::Active,
            0xFFFF_FFFC => Self::Full,
            0xFFFF_FFF8 => Self::Freeing,
            0xFFFF_FFF0 => Self::Corrupt,
            0 => Self::Invalid,
            other => Self::Unknown(other),
        }
    }

    /// Raw state word.
    #[must_use]
    pub const fn to_raw(self) -> u32 {
        match self {
            Self::Uninitialized => 0xFFFF_FFFF,
            Self::Active => 0xFFFF_FFFE,
            Self::Full => 0xFFFF_FFFC,
            Self::Freeing => 0xFFFF_FFF8,
            Self::Corrupt => 0xFFFF_FFF0,
            Self::Invalid => 0,
            Self::Unknown(raw) => raw,
        }
    }

    /// `true` for states whose entries ESP-IDF reads (active, full, freeing).
    #[must_use]
    pub const fn holds_items(self) -> bool {
        matches!(self, Self::Active | Self::Full | Self::Freeing)
    }
}

/// NVS format version byte. ESP-IDF decrements it per format upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FormatVersion {
    /// `0xFF`: format 1 (legacy single-page blobs, type 0x41).
    V1,
    /// `0xFE`: format 2 (multi-page blobs with blob index / data chunks).
    V2,
    /// Any other value. ESP-IDF treats values below 0xFE as a newer format and refuses
    /// to mount (`ESP_ERR_NVS_NEW_VERSION_FOUND`); this crate does not read its entries.
    Unknown(u8),
}

impl FormatVersion {
    /// Decodes the raw version byte.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0xFF => Self::V1,
            0xFE => Self::V2,
            other => Self::Unknown(other),
        }
    }

    /// Raw version byte.
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        match self {
            Self::V1 => 0xFF,
            Self::V2 => 0xFE,
            Self::Unknown(raw) => raw,
        }
    }
}

/// Decoded page header. Header fields are layout metadata, not item values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PageHeader {
    /// Page state.
    pub state: PageState,
    /// Sequence number (meaningless for uninitialized pages).
    pub sequence: u32,
    /// Format version.
    pub version: FormatVersion,
    /// CRC32 stored at offset 28.
    pub stored_crc: u32,
    /// CRC32 computed over bytes 4..28 with [`nvs_crc32`].
    pub computed_crc: u32,
    /// `true` when the 19 reserved bytes are all `0xFF`.
    pub reserved_erased: bool,
}

impl PageHeader {
    /// Decodes a 32-byte header.
    #[must_use]
    pub fn decode(header: &[u8; 32]) -> Self {
        let raw: &[u8] = header;
        Self {
            state: PageState::from_raw(u32_le_at(raw, 0).unwrap_or(u32::MAX)),
            sequence: u32_le_at(raw, 4).unwrap_or(u32::MAX),
            version: FormatVersion::from_raw(raw.get(8).copied().unwrap_or(0xFF)),
            stored_crc: u32_le_at(raw, 28).unwrap_or(u32::MAX),
            computed_crc: raw.get(4..28).map_or(0, nvs_crc32),
            reserved_erased: raw.get(9..28).is_some_and(|r| r.iter().all(|&b| b == 0xFF)),
        }
    }

    /// `true` when the stored CRC matches.
    #[must_use]
    pub const fn crc_ok(&self) -> bool {
        self.stored_crc == self.computed_crc
    }
}

/// State of one entry in the 2-bit-per-entry bitmap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryState {
    /// `0b11`: never written (erased flash).
    Empty,
    /// `0b10`: holds an item header or part of a multi-entry value.
    Written,
    /// `0b00`: discarded; contents are no longer parsed.
    Erased,
    /// `0b01`: not produced by ESP-IDF; indicates inconsistent flash.
    Illegal,
}

impl EntryState {
    /// Decodes the two low bits of `bits`.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b11 => Self::Empty,
            0b10 => Self::Written,
            0b00 => Self::Erased,
            _ => Self::Illegal,
        }
    }

    /// Two-bit encoding.
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::Empty => 0b11,
            Self::Written => 0b10,
            Self::Erased => 0b00,
            Self::Illegal => 0b01,
        }
    }
}

/// A borrowed, exactly 4096-byte page.
#[derive(Clone, Copy)]
pub struct Page<'a> {
    bytes: &'a [u8; PAGE_SIZE],
    index: u32,
}

impl<'a> Page<'a> {
    /// Wraps one page; `index` is the page number within its partition (used in
    /// locations and findings).
    ///
    /// # Errors
    ///
    /// [`Error::PageLength`] unless `bytes.len() == 4096`.
    pub fn new(bytes: &'a [u8], index: u32) -> Result<Self, Error> {
        let bytes: &'a [u8; PAGE_SIZE] = bytes
            .try_into()
            .map_err(|_| Error::PageLength { len: bytes.len() })?;
        Ok(Self { bytes, index })
    }

    /// Page number within the partition.
    #[must_use]
    pub const fn index(&self) -> u32 {
        self.index
    }

    /// Decodes the header (computes its CRC).
    #[must_use]
    pub fn header(&self) -> PageHeader {
        let raw: [u8; HEADER_SIZE] = array_at(self.bytes, 0).unwrap_or([0xFF; HEADER_SIZE]);
        PageHeader::decode(&raw)
    }

    /// `true` when ESP-IDF would read this page's entries: header CRC valid, state
    /// active/full/freeing and format version 1 or 2.
    #[must_use]
    pub fn holds_items(&self) -> bool {
        let h = self.header();
        h.crc_ok() && h.state.holds_items() && !matches!(h.version, FormatVersion::Unknown(_))
    }

    /// `true` when all 4096 bytes are `0xFF`.
    #[must_use]
    pub fn is_erased(&self) -> bool {
        self.bytes.iter().all(|&b| b == 0xFF)
    }

    /// Bitmap state of entry `entry` (`None` when `entry >= 126`).
    ///
    /// Entry `i` lives in bitmap byte `i / 4` at bit shift `(i % 4) * 2`: ESP-IDF packs
    /// 16 entries per little-endian `u32` word, 2 bits each, lowest bits first.
    #[must_use]
    pub fn entry_state(&self, entry: usize) -> Option<EntryState> {
        if entry >= ENTRY_COUNT {
            return None;
        }
        let byte = *self.bytes.get(BITMAP_OFFSET.checked_add(entry / 4)?)?;
        let shift = (entry % 4) * 2;
        Some(EntryState::from_bits(byte >> shift))
    }

    /// Lazy iterator over the page's entries in index order (at most 126 records).
    ///
    /// The iterator reads entries regardless of the page state; use
    /// [`holds_items`](Self::holds_items) to apply ESP-IDF's page filter.
    #[must_use]
    pub const fn entries(&self) -> Entries<'a> {
        Entries {
            page: *self,
            next: 0,
            withheld_until: 0,
        }
    }

    /// The raw 32 bytes of entry `entry`. Crate-internal: raw entries may hold values.
    pub(crate) fn entry_raw(&self, entry: usize) -> Option<&'a [u8; ENTRY_SIZE]> {
        if entry >= ENTRY_COUNT {
            return None;
        }
        let bytes: &'a [u8; PAGE_SIZE] = self.bytes;
        let start = ENTRIES_OFFSET.checked_add(entry.checked_mul(ENTRY_SIZE)?)?;
        let end = start.checked_add(ENTRY_SIZE)?;
        bytes.get(start..end)?.try_into().ok()
    }

    /// `len` payload bytes starting at entry `first_entry`. Crate-internal.
    pub(crate) fn payload(&self, first_entry: usize, len: usize) -> Option<&'a [u8]> {
        let bytes: &'a [u8; PAGE_SIZE] = self.bytes;
        let start = ENTRIES_OFFSET.checked_add(first_entry.checked_mul(ENTRY_SIZE)?)?;
        let end = start.checked_add(len)?;
        bytes.get(start..end)
    }

    /// `true` when entry `entry` is all `0xFF` (no bytes are exposed).
    #[must_use]
    pub fn entry_is_erased(&self, entry: usize) -> bool {
        self.entry_raw(entry)
            .is_some_and(|raw| raw.iter().all(|&b| b == 0xFF))
    }
}

impl fmt::Debug for Page<'_> {
    /// Prints the index and header only; entry bytes are never printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Page")
            .field("index", &self.index)
            .field("header", &self.header())
            .finish_non_exhaustive()
    }
}

/// One step of [`Entries`]. A written multi-entry item is reported once, at its head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EntryRecord {
    /// Bitmap says empty.
    Empty {
        /// Entry location.
        location: ItemLocation,
    },
    /// Bitmap says erased.
    Erased {
        /// Entry location.
        location: ItemLocation,
    },
    /// Bitmap holds the illegal pattern `0b01`.
    Illegal {
        /// Entry location.
        location: ItemLocation,
    },
    /// Bitmap says written, but the entry header CRC does not verify. Nothing derived
    /// from the entry's bytes is exposed: on an encrypted NVS these bytes are
    /// ciphertext, and on a corrupt page they may be part of a value.
    Unverified {
        /// Entry location.
        location: ItemLocation,
    },
    /// Bitmap says written, but an earlier CRC-valid, inconsistent header claims this
    /// entry, so its bytes may be part of a value. Nothing decoded from them is exposed;
    /// their only possible effect is to make the withheld run longer (see [`Entries`]).
    Withheld {
        /// Entry location.
        location: ItemLocation,
    },
    /// A written entry whose header CRC verifies and that no inconsistent header claims.
    Item(Item),
}

/// Lazy, bounded iterator over a page's entries; see [`Page::entries`].
///
/// Stepping follows ESP-IDF: after a consistent item the iterator skips its `span`
/// entries; after anything else it advances by one.
///
/// ESP-IDF goes on to read the entries after an inconsistent header as item headers,
/// although they may hold the value of the broken item. This iterator yields the written
/// ones among the entries that header claims (span field, or the span implied by the
/// size field if larger) as [`EntryRecord::Withheld`]. A withheld entry that itself
/// verifies as a header extends the run by what it claims, so normal decoding resumes
/// only at an entry where ESP-IDF's own walk would also start reading an item.
#[derive(Clone)]
pub struct Entries<'a> {
    page: Page<'a>,
    next: usize,
    /// Written entries below this index are withheld.
    withheld_until: usize,
}

impl Entries<'_> {
    /// Entries still to be withheld in the current run. Called right after an
    /// inconsistent item was yielded, this is what that header caused to be withheld.
    pub(crate) fn withheld_ahead(&self) -> u8 {
        let mut ahead = self.clone();
        let mut count: u8 = 0;
        while ahead.next < ahead.withheld_until {
            match ahead.next() {
                Some(EntryRecord::Withheld { .. }) => count = count.saturating_add(1),
                Some(_) => {}
                None => break,
            }
        }
        count
    }
}

impl fmt::Debug for Entries<'_> {
    /// Prints the page and position only. The end of a withheld run may come from a span
    /// byte that is part of a value, so it is left out.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entries")
            .field("page", &self.page)
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

impl Iterator for Entries<'_> {
    type Item = EntryRecord;

    fn next(&mut self) -> Option<EntryRecord> {
        let index = self.next;
        if index >= ENTRY_COUNT {
            return None;
        }
        let entry = u8::try_from(index).ok()?;
        let location = ItemLocation::new(self.page.index, entry);
        let state = self.page.entry_state(index)?;
        let (record, step) = match state {
            EntryState::Empty => (EntryRecord::Empty { location }, 1),
            EntryState::Erased => (EntryRecord::Erased { location }, 1),
            EntryState::Illegal => (EntryRecord::Illegal { location }, 1),
            EntryState::Written if index < self.withheld_until => {
                if let Some(end) = claimed_end(&self.page, index) {
                    self.withheld_until = self.withheld_until.max(end);
                }
                (EntryRecord::Withheld { location }, 1)
            }
            EntryState::Written => match decode_written(&self.page, index) {
                Some(item) => {
                    if !item.is_consistent() {
                        self.withheld_until = claimed_end(&self.page, index).unwrap_or(0);
                    }
                    let step = item.entries_used();
                    (EntryRecord::Item(item), step)
                }
                None => (EntryRecord::Unverified { location }, 1),
            },
        };
        self.next = index.saturating_add(step.max(1));
        Some(record)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = ENTRY_COUNT.saturating_sub(self.next);
        (usize::from(remaining > 0), Some(remaining))
    }
}

impl core::iter::FusedIterator for Entries<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_constants_fill_a_page() {
        assert_eq!(ENTRIES_OFFSET + ENTRY_COUNT * ENTRY_SIZE, PAGE_SIZE);
        // 126 entries x 2 bits = 252 bits; the last 4 bits of the 256-bit bitmap are unused.
        assert_eq!(256 - 2 * ENTRY_COUNT, 4);
    }

    #[test]
    fn state_round_trips() {
        for raw in [0xFFFF_FFFF, 0xFFFF_FFFE, 0xFFFF_FFFC, 0xFFFF_FFF8, 0xFFFF_FFF0, 0, 7] {
            assert_eq!(PageState::from_raw(raw).to_raw(), raw);
        }
        assert_eq!(PageState::from_raw(7), PageState::Unknown(7));
        for raw in 0..=u8::MAX {
            assert_eq!(FormatVersion::from_raw(raw).to_raw(), raw);
        }
        for bits in 0..4u8 {
            assert_eq!(EntryState::from_bits(bits).bits(), bits);
        }
    }

    #[test]
    fn page_length_must_be_exact() {
        let buf = [0xFFu8; PAGE_SIZE + 1];
        assert_eq!(Page::new(&buf[..PAGE_SIZE - 1], 0).err(), Some(Error::PageLength { len: 4095 }));
        assert_eq!(Page::new(&buf, 0).err(), Some(Error::PageLength { len: 4097 }));
        assert!(Page::new(&buf[..PAGE_SIZE], 0).is_ok());
    }

    #[test]
    fn erased_page_is_uninitialized_and_all_empty() {
        let buf = [0xFFu8; PAGE_SIZE];
        let page = Page::new(&buf, 3).unwrap();
        assert!(page.is_erased());
        assert!(!page.holds_items());
        assert_eq!(page.header().state, PageState::Uninitialized);
        assert_eq!(page.entry_state(125), Some(EntryState::Empty));
        assert_eq!(page.entry_state(126), None);
        assert_eq!(page.entries().count(), ENTRY_COUNT);
        assert!(page
            .entries()
            .all(|r| matches!(r, EntryRecord::Empty { location } if location.page == 3)));
    }

    #[test]
    fn bitmap_bit_order() {
        let mut buf = [0xFFu8; PAGE_SIZE];
        // Hand derivation: entries 0..=3 share byte 32. Entry 0 = bits 0-1, entry 1 =
        // bits 2-3, entry 2 = bits 4-5, entry 3 = bits 6-7. Written/Erased/Illegal/Empty
        // = 0b10, 0b00, 0b01, 0b11 -> 0b11_01_00_10 = 0xD2.
        buf[32] = 0xD2;
        // Entry 125 = byte 32 + 31 = 63, shift (125 % 4) * 2 = 2: erased -> clear bits 2-3.
        buf[63] = 0xF3;
        let page = Page::new(&buf, 0).unwrap();
        assert_eq!(page.entry_state(0), Some(EntryState::Written));
        assert_eq!(page.entry_state(1), Some(EntryState::Erased));
        assert_eq!(page.entry_state(2), Some(EntryState::Illegal));
        assert_eq!(page.entry_state(3), Some(EntryState::Empty));
        assert_eq!(page.entry_state(124), Some(EntryState::Empty));
        assert_eq!(page.entry_state(125), Some(EntryState::Erased));
    }

    #[test]
    fn debug_omits_entry_bytes() {
        let mut buf = [0xFFu8; PAGE_SIZE];
        buf[ENTRIES_OFFSET..ENTRIES_OFFSET + 8].copy_from_slice(b"QWERTYUI");
        let page = Page::new(&buf, 0).unwrap();
        let s = std::format!("{page:?}");
        assert!(!s.contains("QWERTYUI"));
    }
}
