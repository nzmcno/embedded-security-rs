//! The signature sector: up to three contiguous blocks in one 4 KiB sector.
//!
//! ESP-IDF `struct ets_secure_boot_signature` holds `block[3]` (3 × 1216 =
//! 3648 bytes) followed by padding to 4096 bytes; unused space is erased
//! flash (`0xFF`). Each block is validated independently (ESP-IDF does not
//! stop at the first invalid block).

use core::fmt;

use crate::block::{SignatureBlock, BLOCK_LEN};
use crate::Error;

/// Size of the signature sector.
pub const SECTOR_LEN: usize = 4096;
/// Maximum number of signature blocks in a sector.
pub const MAX_BLOCKS: usize = 3;
/// Bytes occupied by the three block slots.
pub const SIGNATURE_AREA_LEN: usize = BLOCK_LEN * MAX_BLOCKS;

/// The state of one block slot.
///
/// `#[non_exhaustive]`: further states (e.g. a recognised but unsupported
/// block type) may be added; code outside this crate that matches on a
/// `Slot` needs a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Slot<'a> {
    /// Magic, version and CRC are valid. Not a verified signature.
    Valid(SignatureBlock<'a>),
    /// All 1216 bytes are `0xFF` (erased flash): no block.
    Erased,
    /// Something other than erased flash that is not a valid block.
    Invalid(Error),
}

impl Slot<'_> {
    /// `true` for [`Slot::Valid`].
    #[must_use]
    pub fn is_valid(&self) -> bool {
        matches!(self, Self::Valid(_))
    }
}

/// A borrowed view of a signature sector (at least [`SIGNATURE_AREA_LEN`]
/// bytes; anything beyond [`SECTOR_LEN`] is ignored).
///
/// ```rust,ignore
/// let sector = SignatureSector::parse(&image[sig_offset..])?;
/// for (i, slot) in sector.slots().iter().enumerate() {
///     match slot {
///         Slot::Valid(b) => println!("slot {i}: rsa e={} crc ok", b.rsa_exponent()),
///         Slot::Erased => println!("slot {i}: empty"),
///         Slot::Invalid(e) => println!("slot {i}: {e}"),
///         _ => println!("slot {i}: unknown state"), // `Slot` is non_exhaustive
///     }
/// }
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SignatureSector<'a> {
    bytes: &'a [u8],
}

/// Prints the borrowed length and the three slot states, never the raw sector
/// bytes (up to 4096 octets of public keys, signatures and padding).
impl fmt::Debug for SignatureSector<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignatureSector")
            .field("len", &self.bytes.len())
            .field("slots", &self.slots())
            .finish()
    }
}

impl<'a> SignatureSector<'a> {
    /// Wraps `bytes` (the sector start).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if fewer than [`SIGNATURE_AREA_LEN`] bytes are given.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < SIGNATURE_AREA_LEN {
            return Err(Error::Truncated {
                needed: SIGNATURE_AREA_LEN,
                available: bytes.len(),
            });
        }
        let end = bytes.len().min(SECTOR_LEN);
        let bytes = bytes.get(..end).unwrap_or(bytes);
        Ok(Self { bytes })
    }

    /// State of slot `index` (0..3), or `None` for an index ≥ 3.
    #[must_use]
    pub fn slot(&self, index: usize) -> Option<Slot<'a>> {
        if index >= MAX_BLOCKS {
            return None;
        }
        let start = index.checked_mul(BLOCK_LEN)?;
        let end = start.checked_add(BLOCK_LEN)?;
        let bytes: &'a [u8] = self.bytes;
        let chunk = bytes.get(start..end)?;
        if chunk.iter().all(|&b| b == 0xFF) {
            return Some(Slot::Erased);
        }
        Some(match SignatureBlock::parse(chunk) {
            Ok(block) => Slot::Valid(block),
            Err(e) => Slot::Invalid(e),
        })
    }

    /// States of all three slots.
    #[must_use]
    pub fn slots(&self) -> [Slot<'a>; MAX_BLOCKS] {
        let missing = Slot::Invalid(Error::Truncated {
            needed: SIGNATURE_AREA_LEN,
            available: self.bytes.len(),
        });
        [
            self.slot(0).unwrap_or(missing),
            self.slot(1).unwrap_or(missing),
            self.slot(2).unwrap_or(missing),
        ]
    }

    /// Structurally valid blocks in slot order.
    pub fn valid_blocks(&self) -> impl Iterator<Item = SignatureBlock<'a>> {
        let sector = *self;
        (0..MAX_BLOCKS).filter_map(move |i| match sector.slot(i) {
            Some(Slot::Valid(b)) => Some(b),
            _ => None,
        })
    }

    /// Number of structurally valid blocks (0..=3).
    #[must_use]
    pub fn valid_count(&self) -> usize {
        self.valid_blocks().count()
    }

    /// `true`/`false` whether bytes 3648..4096 are all `0xFF`; `None` when
    /// fewer than [`SECTOR_LEN`] bytes were supplied.
    #[must_use]
    pub fn trailing_padding_is_erased(&self) -> Option<bool> {
        let tail = self.bytes.get(SIGNATURE_AREA_LEN..SECTOR_LEN)?;
        Some(tail.iter().all(|&b| b == 0xFF))
    }

    /// Index of the first valid block whose key digest equals `efuse_digest`
    /// (a SHA-256 key digest read from the device's eFuse by the operator).
    ///
    /// A match means the block *claims* that key; it does not prove the
    /// signature is genuine.
    #[cfg(feature = "sha2")]
    #[must_use]
    pub fn find_key_digest(&self, efuse_digest: &[u8; crate::block::DIGEST_LEN]) -> Option<usize> {
        (0..MAX_BLOCKS).find(|&i| match self.slot(i) {
            Some(Slot::Valid(b)) => &b.key_digest() == efuse_digest,
            _ => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::tests::synthetic_block;
    use std::vec::Vec;

    fn sector(slots: [Option<[u8; BLOCK_LEN]>; 3]) -> Vec<u8> {
        let mut s = std::vec![0xFFu8; SECTOR_LEN];
        for (i, b) in slots.iter().enumerate() {
            if let Some(b) = b {
                s[i * BLOCK_LEN..(i + 1) * BLOCK_LEN].copy_from_slice(b);
            }
        }
        s
    }

    #[test]
    fn valid_erased_corrupted() {
        let good = synthetic_block();
        let mut bad = good;
        bad[100] ^= 0xFF;
        let s = sector([Some(good), None, Some(bad)]);
        let sec = SignatureSector::parse(&s).unwrap();
        let slots = sec.slots();
        assert!(slots[0].is_valid());
        assert_eq!(slots[1], Slot::Erased);
        assert!(matches!(slots[2], Slot::Invalid(Error::CrcMismatch { .. })));
        assert_eq!(sec.valid_count(), 1);
        assert_eq!(sec.trailing_padding_is_erased(), Some(true));
        assert_eq!(sec.slot(3), None);
    }

    #[test]
    fn independent_slots_after_invalid_one() {
        let good = synthetic_block();
        let mut zeros = [0u8; BLOCK_LEN];
        zeros[0] = 0; // not erased, bad magic
        let s = sector([Some(zeros), Some(good), Some(good)]);
        let sec = SignatureSector::parse(&s).unwrap();
        assert_eq!(sec.slot(0), Some(Slot::Invalid(Error::BadMagic(0))));
        assert_eq!(sec.valid_count(), 2);
        let first = sec.valid_blocks().next().unwrap();
        assert_eq!(first.as_bytes(), &good);
    }

    #[test]
    fn length_boundaries() {
        let s = sector([None, None, None]);
        assert_eq!(
            SignatureSector::parse(&s[..SIGNATURE_AREA_LEN - 1]),
            Err(Error::Truncated { needed: SIGNATURE_AREA_LEN, available: SIGNATURE_AREA_LEN - 1 })
        );
        let short = SignatureSector::parse(&s[..SIGNATURE_AREA_LEN]).unwrap();
        assert_eq!(short.trailing_padding_is_erased(), None);
        assert_eq!(short.valid_count(), 0);
        let mut long = s.clone();
        long.extend_from_slice(&[0u8; 100]); // beyond the sector: ignored
        let sec = SignatureSector::parse(&long).unwrap();
        assert_eq!(sec.trailing_padding_is_erased(), Some(true));
    }

    #[test]
    fn dirty_padding_reported() {
        let mut s = sector([Some(synthetic_block()), None, None]);
        s[SECTOR_LEN - 1] = 0;
        let sec = SignatureSector::parse(&s).unwrap();
        assert_eq!(sec.trailing_padding_is_erased(), Some(false));
        assert_eq!(sec.valid_count(), 1);
    }

    #[test]
    fn debug_is_a_summary() {
        let s = sector([None, None, None]);
        let sec = SignatureSector::parse(&s).unwrap();
        let text = std::format!("{sec:?}");
        assert!(text.starts_with("SignatureSector { len: 4096, slots: ["), "{text}");
        assert!(text.contains("Erased"), "{text}");
        // 4096 erased octets would print as many `255` entries if the raw
        // slice were shown.
        assert!(!text.contains("255"), "{text}");
        assert!(text.len() < 200, "{text}");
    }
}
