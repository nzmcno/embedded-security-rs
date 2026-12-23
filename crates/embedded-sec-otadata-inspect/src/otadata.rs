//! The two-sector OTA data partition and the active entry rule.

use core::fmt;

use crate::entry::{SelectEntry, ENTRY_SIZE};
use crate::error::Error;

/// Flash sector size: entry 1 starts this many bytes after entry 0.
pub const SECTOR_SIZE: usize = 0x1000;

/// Smallest OTA data partition the ESP-IDF bootloader accepts (two sectors).
pub const OTADATA_MIN_LEN: usize = 2 * SECTOR_SIZE;

/// Identifies one of the two entries (`otadata[0]` / `otadata[1]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryIndex {
    /// `otadata[0]`, at partition offset 0x0.
    First,
    /// `otadata[1]`, at partition offset 0x1000.
    Second,
}

impl EntryIndex {
    /// 0 or 1, as in ESP-IDF's `otadata[i]`.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::First => 0,
            Self::Second => 1,
        }
    }

    /// Byte offset of the entry in the partition.
    #[must_use]
    pub const fn offset(self) -> usize {
        match self {
            Self::First => 0,
            Self::Second => SECTOR_SIZE,
        }
    }
}

impl fmt::Display for EntryIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "otadata[{}]", self.number())
    }
}

/// A decoded OTA data partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OtaData {
    first: SelectEntry,
    second: SelectEntry,
    /// Whether the rest of each sector is erased; `None` when only entries were supplied.
    tails_erased: Option<(bool, bool)>,
}

impl OtaData {
    /// Builds the view from the two entries alone, e.g. read on-device from partition
    /// offsets 0x0 and 0x1000. The remainder of the sectors is then not inspected.
    #[must_use]
    pub const fn from_entries(first: SelectEntry, second: SelectEntry) -> Self {
        Self {
            first,
            second,
            tails_erased: None,
        }
    }

    /// One of the two entries.
    #[must_use]
    pub const fn entry(&self, index: EntryIndex) -> &SelectEntry {
        match index {
            EntryIndex::First => &self.first,
            EntryIndex::Second => &self.second,
        }
    }

    /// Both entries with their index, in partition order.
    #[must_use]
    pub const fn entries(&self) -> [(EntryIndex, &SelectEntry); 2] {
        [
            (EntryIndex::First, &self.first),
            (EntryIndex::Second, &self.second),
        ]
    }

    /// Whether the 4064 bytes after the entry in its sector are all `0xFF`. `None` when
    /// they were not supplied ([`OtaData::from_entries`]).
    #[must_use]
    pub fn tail_is_erased(&self, index: EntryIndex) -> Option<bool> {
        self.tails_erased.map(|(first, second)| match index {
            EntryIndex::First => first,
            EntryIndex::Second => second,
        })
    }

    /// The active entry as stored: the valid entry with the higher sequence number, entry 0
    /// on a tie, `None` when neither is valid (`bootloader_common_get_active_otadata`).
    ///
    /// This is the state *before* a boot. With app rollback enabled the bootloader first
    /// rewrites `PENDING_VERIFY` to `ABORTED`; use [`crate::predict_boot`] for that.
    #[must_use]
    pub fn active_entry(&self) -> Option<EntryIndex> {
        newest(&self.first, &self.second, SelectEntry::is_valid)
    }

    /// The entry with the higher sequence number among those whose CRC matches, whatever
    /// their state is.
    #[must_use]
    pub fn newest_verified_entry(&self) -> Option<EntryIndex> {
        newest(&self.first, &self.second, SelectEntry::is_verified)
    }
}

/// `bootloader_common_select_otadata(.., max = true)` over the entries `accept` admits.
pub(crate) fn newest(
    first: &SelectEntry,
    second: &SelectEntry,
    accept: fn(&SelectEntry) -> bool,
) -> Option<EntryIndex> {
    match (accept(first), accept(second)) {
        (true, true) if first.sequence() >= second.sequence() => Some(EntryIndex::First),
        (true, true) | (false, true) => Some(EntryIndex::Second),
        (true, false) => Some(EntryIndex::First),
        (false, false) => None,
    }
}

/// Decodes an OTA data partition image.
///
/// `bytes` starts at partition offset 0. Bytes after [`OTADATA_MIN_LEN`] are ignored:
/// ESP-IDF reads only the two entries.
///
/// # Errors
///
/// [`Error::Truncated`] if fewer than [`OTADATA_MIN_LEN`] bytes are supplied.
pub fn parse_otadata(bytes: &[u8]) -> Result<OtaData, Error> {
    let truncated = Error::Truncated {
        needed: OTADATA_MIN_LEN,
        actual: bytes.len(),
    };
    let (sector0, rest) = bytes.split_at_checked(SECTOR_SIZE).ok_or(truncated)?;
    let sector1 = rest.get(..SECTOR_SIZE).ok_or(truncated)?;
    let (raw0, tail0) = sector0
        .split_first_chunk::<ENTRY_SIZE>()
        .ok_or(truncated)?;
    let (raw1, tail1) = sector1
        .split_first_chunk::<ENTRY_SIZE>()
        .ok_or(truncated)?;
    Ok(OtaData {
        first: SelectEntry::from_bytes(raw0),
        second: SelectEntry::from_bytes(raw1),
        tails_erased: Some((all_erased(tail0), all_erased(tail1))),
    })
}

fn all_erased(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0xFF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crc::ota_select_crc;
    use std::string::ToString;
    use std::vec;

    fn entry(sequence: u32, state: u32) -> SelectEntry {
        let mut raw = [0xFF; ENTRY_SIZE];
        raw[0..4].copy_from_slice(&sequence.to_le_bytes());
        raw[24..28].copy_from_slice(&state.to_le_bytes());
        raw[28..32].copy_from_slice(&ota_select_crc(sequence).to_le_bytes());
        SelectEntry::from_bytes(&raw)
    }

    #[test]
    fn index_properties() {
        assert_eq!(EntryIndex::First.number(), 0);
        assert_eq!(EntryIndex::Second.number(), 1);
        assert_eq!(EntryIndex::First.offset(), 0);
        assert_eq!(EntryIndex::Second.offset(), 0x1000);
        assert_eq!(EntryIndex::Second.to_string(), "otadata[1]");
    }

    #[test]
    fn active_is_higher_sequence() {
        let a = OtaData::from_entries(entry(1, 2), entry(2, 2));
        assert_eq!(a.active_entry(), Some(EntryIndex::Second));
        let b = OtaData::from_entries(entry(3, 2), entry(2, 2));
        assert_eq!(b.active_entry(), Some(EntryIndex::First));
    }

    #[test]
    fn tie_selects_first() {
        let d = OtaData::from_entries(entry(7, 2), entry(7, 2));
        assert_eq!(d.active_entry(), Some(EntryIndex::First));
    }

    #[test]
    fn rejected_entry_is_skipped_but_still_newest_verified() {
        let d = OtaData::from_entries(entry(1, 2), entry(2, 4));
        assert_eq!(d.active_entry(), Some(EntryIndex::First));
        assert_eq!(d.newest_verified_entry(), Some(EntryIndex::Second));
    }

    #[test]
    fn no_entry_active() {
        let erased = SelectEntry::from_bytes(&[0xFF; ENTRY_SIZE]);
        let d = OtaData::from_entries(erased, erased);
        assert_eq!(d.active_entry(), None);
        assert_eq!(d.newest_verified_entry(), None);
        assert_eq!(d.tail_is_erased(EntryIndex::First), None);
    }

    #[test]
    fn parse_reads_both_sectors_and_tails() {
        let mut image = vec![0xFFu8; OTADATA_MIN_LEN];
        image[0] = 0x11; // first byte of entry 0
        image[SECTOR_SIZE] = 0x22; // first byte of entry 1
        let d = parse_otadata(&image).unwrap();
        assert_eq!(d.entry(EntryIndex::First).sequence(), 0xFFFF_FF11);
        assert_eq!(d.entry(EntryIndex::Second).sequence(), 0xFFFF_FF22);
        assert_eq!(d.tail_is_erased(EntryIndex::First), Some(true));
        assert_eq!(d.tail_is_erased(EntryIndex::Second), Some(true));

        image[SECTOR_SIZE - 1] = 0x00; // last byte of sector 0
        image[SECTOR_SIZE + ENTRY_SIZE] = 0x00; // first tail byte of sector 1
        let d = parse_otadata(&image).unwrap();
        assert_eq!(d.tail_is_erased(EntryIndex::First), Some(false));
        assert_eq!(d.tail_is_erased(EntryIndex::Second), Some(false));
    }
}
