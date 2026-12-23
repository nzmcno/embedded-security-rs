//! Table-level parsing: slot walk, MD5 record and end marker.

use core::fmt;
use core::iter::{Enumerate, FusedIterator};
use core::slice::ChunksExact;

use crate::entry::{PartitionEntry, ENTRY_LEN, ENTRY_MAGIC};
use crate::Error;

/// Maximum table length (`ESP_PARTITION_TABLE_MAX_LEN`, 0xC00 bytes = 96 slots).
pub const MAX_TABLE_LEN: usize = 0xC00;
/// Maximum number of partition entries (one slot is needed for the end marker).
pub const MAX_ENTRIES: usize = MAX_TABLE_LEN / ENTRY_LEN - 1;
/// MD5 record magic, little-endian u16 (bytes `EB EB`).
pub const MD5_MAGIC: u16 = 0xEBEB;
/// Length of the MD5 digest in the MD5 record.
pub const MD5_LEN: usize = 16;

/// MD5 checksum record found in the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Md5Record {
    slot: usize,
    stored: [u8; MD5_LEN],
    padding_ok: bool,
}

/// Outcome of comparing the table's MD5 record.
///
/// MD5 here detects accidental corruption only; it offers no protection against
/// deliberate modification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Md5Status {
    /// The table has no MD5 record.
    NotPresent,
    /// A record exists but was not compared.
    NotChecked,
    /// Stored digest equals the digest of all preceding slots.
    Match,
    /// Stored digest differs.
    Mismatch,
}

/// Borrowed view of a structurally valid partition table.
#[derive(Clone, Copy)]
pub struct PartitionTable<'a> {
    /// Slots before the end marker (entries and the optional MD5 record).
    slots: &'a [u8],
    entry_count: usize,
    md5: Option<Md5Record>,
    entries_after_md5: usize,
}

/// Parses a binary partition table.
///
/// Reads 32-byte slots from the start of `bytes` (at most [`MAX_TABLE_LEN`] bytes are
/// examined) until the end marker, following the acceptance rules of the ESP-IDF
/// bootloader: each slot must be an entry, the single MD5 record, or the end marker
/// (first four bytes `0xFF`). Entries are decoded lazily by [`PartitionTable::entries`].
///
/// # Errors
///
/// [`Error::InvalidMagic`], [`Error::DuplicateMd5`], [`Error::MissingTerminator`] or
/// [`Error::Truncated`].
pub fn parse_table(bytes: &[u8]) -> Result<PartitionTable<'_>, Error> {
    let limit = bytes.len().min(MAX_TABLE_LEN);
    let region = bytes.get(..limit).unwrap_or(&[]);
    let mut entry_count = 0usize;
    let mut entries_after_md5 = 0usize;
    let mut md5: Option<Md5Record> = None;

    for (i, chunk) in region.chunks_exact(ENTRY_LEN).enumerate() {
        let slot = u8::try_from(i).unwrap_or(u8::MAX);
        let Some(c) = chunk.first_chunk::<ENTRY_LEN>() else {
            break;
        };
        let magic = u16::from_le_bytes([c[0], c[1]]);
        if magic == 0xFFFF && c[2] == 0xFF && c[3] == 0xFF {
            let end = i.saturating_mul(ENTRY_LEN);
            return Ok(PartitionTable {
                slots: region.get(..end).unwrap_or(&[]),
                entry_count,
                md5,
                entries_after_md5,
            });
        }
        match magic {
            ENTRY_MAGIC => {
                entry_count += 1;
                if md5.is_some() {
                    entries_after_md5 += 1;
                }
            }
            MD5_MAGIC => {
                if md5.is_some() {
                    return Err(Error::DuplicateMd5 { slot });
                }
                let mut stored = [0u8; MD5_LEN];
                stored.copy_from_slice(&c[16..32]);
                md5 = Some(Md5Record {
                    slot: i,
                    stored,
                    padding_ok: c[2..16].iter().all(|&b| b == 0xFF),
                });
            }
            other => return Err(Error::InvalidMagic { slot, magic: other }),
        }
    }

    if limit < MAX_TABLE_LEN {
        Err(Error::Truncated)
    } else {
        Err(Error::MissingTerminator)
    }
}

impl<'a> PartitionTable<'a> {
    /// Lazily decoded entries in slot order (the MD5 record is skipped).
    #[must_use]
    pub fn entries(&self) -> Entries<'a> {
        Entries {
            inner: self.slots.chunks_exact(ENTRY_LEN).enumerate(),
        }
    }

    /// Number of partition entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entry_count
    }

    /// `true` when the table has no entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    /// Number of entries placed after the MD5 record (not covered by it).
    #[must_use]
    pub const fn entries_after_md5(&self) -> usize {
        self.entries_after_md5
    }

    /// The stored MD5 digest, if the table has an MD5 record.
    #[must_use]
    pub fn md5_stored(&self) -> Option<&[u8; MD5_LEN]> {
        self.md5.as_ref().map(|m| &m.stored)
    }

    /// `true` when bytes 2..16 of the MD5 record are all `0xFF` (or no record exists).
    #[must_use]
    pub fn md5_padding_ok(&self) -> bool {
        self.md5.map_or(true, |m| m.padding_ok)
    }

    /// Bytes covered by the MD5 record: every slot before it. Hash these with an MD5
    /// implementation (for example the ESP32 ROM helper) and pass the result to
    /// [`PartitionTable::check_md5_with`].
    #[must_use]
    pub fn md5_covered_bytes(&self) -> Option<&'a [u8]> {
        let m = self.md5?;
        self.slots.get(..m.slot.checked_mul(ENTRY_LEN)?)
    }

    /// [`Md5Status::NotPresent`] or [`Md5Status::NotChecked`], without hashing.
    #[must_use]
    pub const fn unchecked_md5_status(&self) -> Md5Status {
        if self.md5.is_some() {
            Md5Status::NotChecked
        } else {
            Md5Status::NotPresent
        }
    }

    /// Compares the stored digest with one computed by the caller over
    /// [`PartitionTable::md5_covered_bytes`].
    #[must_use]
    pub fn check_md5_with(&self, computed: &[u8; MD5_LEN]) -> Md5Status {
        match &self.md5 {
            None => Md5Status::NotPresent,
            Some(m) if &m.stored == computed => Md5Status::Match,
            Some(_) => Md5Status::Mismatch,
        }
    }

    /// Computes MD5 over [`PartitionTable::md5_covered_bytes`] with RustCrypto `md-5`
    /// and compares it with the stored digest.
    #[cfg(feature = "md5")]
    #[must_use]
    pub fn verify_md5(&self) -> Md5Status {
        use md5::{Digest, Md5};
        let Some(covered) = self.md5_covered_bytes() else {
            return Md5Status::NotPresent;
        };
        let digest = Md5::digest(covered);
        let mut computed = [0u8; MD5_LEN];
        computed.copy_from_slice(digest.as_slice());
        self.check_md5_with(&computed)
    }
}

impl fmt::Debug for PartitionTable<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartitionTable")
            .field("entries", &self.entry_count)
            .field("has_md5", &self.md5.is_some())
            .field("entries_after_md5", &self.entries_after_md5)
            .finish()
    }
}

/// Iterator over the entries of a [`PartitionTable`].
#[derive(Debug, Clone)]
pub struct Entries<'a> {
    inner: Enumerate<ChunksExact<'a, u8>>,
}

impl Iterator for Entries<'_> {
    type Item = PartitionEntry;

    fn next(&mut self) -> Option<PartitionEntry> {
        for (i, chunk) in self.inner.by_ref() {
            let slot = u8::try_from(i).unwrap_or(u8::MAX);
            if let Some(entry) = chunk
                .first_chunk::<ENTRY_LEN>()
                .and_then(|c| PartitionEntry::parse(slot, c))
            {
                return Some(entry);
            }
        }
        None
    }
}

impl FusedIterator for Entries<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(ptype: u8, subtype: u8, offset: u32, size: u32) -> [u8; 32] {
        let mut r = [0u8; 32];
        r[0] = 0xAA;
        r[1] = 0x50;
        r[2] = ptype;
        r[3] = subtype;
        r[4..8].copy_from_slice(&offset.to_le_bytes());
        r[8..12].copy_from_slice(&size.to_le_bytes());
        r[12] = b'p';
        r
    }

    fn table(slots: &[[u8; 32]]) -> std::vec::Vec<u8> {
        let mut v = std::vec::Vec::new();
        for s in slots {
            v.extend_from_slice(s);
        }
        v.resize(MAX_TABLE_LEN, 0xFF);
        v
    }

    #[test]
    fn empty_table() {
        let t = parse_table(&[0xFF; MAX_TABLE_LEN]).unwrap();
        assert!(t.is_empty());
        assert_eq!(t.entries().count(), 0);
        assert_eq!(t.unchecked_md5_status(), Md5Status::NotPresent);
        // Only the first four bytes of the end marker matter.
        assert!(parse_table(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_ok());
    }

    #[test]
    fn counts_and_md5_record() {
        let mut md5 = [0xFFu8; 32];
        md5[0] = 0xEB;
        md5[1] = 0xEB;
        md5[16..32].copy_from_slice(&[7u8; 16]);
        let bytes = table(&[entry(1, 2, 0x9000, 0x6000), entry(0, 0, 0x10000, 0x10000), md5]);
        let t = parse_table(&bytes).unwrap();
        assert_eq!(t.len(), 2);
        assert_eq!(t.entries().count(), 2);
        assert_eq!(t.md5_stored(), Some(&[7u8; 16]));
        assert_eq!(t.md5_covered_bytes().map(<[u8]>::len), Some(64));
        assert!(t.md5_padding_ok());
        assert_eq!(t.check_md5_with(&[7u8; 16]), Md5Status::Match);
        assert_eq!(t.check_md5_with(&[8u8; 16]), Md5Status::Mismatch);
        assert_eq!(t.entries_after_md5(), 0);
    }

    #[test]
    fn structural_errors() {
        let mut bad = entry(1, 2, 0x9000, 0x6000);
        bad[0] = 0x00;
        assert_eq!(
            parse_table(&table(&[bad])).err(),
            Some(Error::InvalidMagic { slot: 0, magic: 0x5000 })
        );
        let mut md5 = [0xFFu8; 32];
        md5[0] = 0xEB;
        md5[1] = 0xEB;
        assert_eq!(
            parse_table(&table(&[md5, md5])).err(),
            Some(Error::DuplicateMd5 { slot: 1 })
        );
        assert_eq!(parse_table(&[]).err(), Some(Error::Truncated));
        assert_eq!(parse_table(&[0xFF; 31]).err(), Some(Error::Truncated));
        let full: std::vec::Vec<u8> = (0..96).flat_map(|_| entry(1, 2, 0x9000, 0x1000)).collect();
        assert_eq!(parse_table(&full).err(), Some(Error::MissingTerminator));
    }

    #[test]
    fn max_entries_boundary() {
        let slots: std::vec::Vec<[u8; 32]> =
            (0..MAX_ENTRIES).map(|_| entry(1, 2, 0x9000, 0x1000)).collect();
        let bytes = table(&slots);
        let t = parse_table(&bytes).unwrap();
        assert_eq!(t.len(), MAX_ENTRIES);
        assert_eq!(t.entries().last().map(|e| e.slot), Some(94));
    }
}
