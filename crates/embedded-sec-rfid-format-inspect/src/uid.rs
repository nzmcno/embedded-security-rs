//! UID values, cascade levels and redaction.
//!
//! A UID is an identifier, not a secret, but it is personal/asset data:
//! `Debug` never prints UID bytes, and [`Uid::redacted`] offers a masked
//! `Display` form for logs and exports. UIDs must never be used as an
//! authentication factor: they are readable by any reader in range.

use core::fmt;

use crate::atqa_sak::UidSize;
use crate::error::Error;

/// Cascade tag value that starts every non-final cascade level.
pub const CASCADE_TAG: u8 = 0x88;

/// Classification of the first UID byte, paraphrased from ISO/IEC 14443-3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UidKind {
    /// Single size, `uid0 = 0x08`: remaining bytes are a random number
    /// generated per activation (not a stable identifier).
    RandomId,
    /// Single size, low nibble `0xF`: fixed number, not unique.
    FixedNonUnique,
    /// Single size, low nibble `0x8` other than `0x08`: reserved.
    Rfu,
    /// Single size, any other value: proprietary fixed number.
    ProprietaryFixed,
    /// Double or triple size: `uid0` is a manufacturer code (ISO/IEC 7816-6
    /// registry, not tabulated by this crate).
    ManufacturerCoded {
        /// The manufacturer code byte.
        manufacturer: u8,
    },
}

/// A 4-, 7- or 10-byte UID. `Debug` is redacting.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Uid {
    bytes: [u8; 10],
    len: u8,
}

impl Uid {
    /// Largest UID length (triple size).
    pub const MAX_LEN: usize = 10;

    /// Creates a UID from 4, 7 or 10 bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidUidLength`] for any other length.
    pub fn new(bytes: &[u8]) -> Result<Self, Error> {
        let len: u8 = match bytes.len() {
            4 => 4,
            7 => 7,
            10 => 10,
            len => return Err(Error::InvalidUidLength { len }),
        };
        let mut buf = [0_u8; 10];
        let dst = buf
            .get_mut(..bytes.len())
            .ok_or(Error::InvalidUidLength { len: bytes.len() })?;
        dst.copy_from_slice(bytes);
        Ok(Self { bytes: buf, len })
    }

    /// The UID bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// Length in bytes (4, 7 or 10).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Always `false`; present for API symmetry with `len`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// UID size class.
    #[must_use]
    pub const fn size(&self) -> UidSize {
        match self.len {
            4 => UidSize::Single,
            7 => UidSize::Double,
            _ => UidSize::Triple,
        }
    }

    /// First byte (`uid0`).
    #[must_use]
    pub const fn first_byte(&self) -> u8 {
        let [first, ..] = self.bytes;
        first
    }

    /// First byte of the final cascade level (`uid0`, `uid3` or `uid6`).
    #[must_use]
    pub fn final_level_first_byte(&self) -> u8 {
        let index = match self.size() {
            UidSize::Single | UidSize::Rfu => 0,
            UidSize::Double => 3,
            UidSize::Triple => 6,
        };
        self.bytes.get(index).copied().unwrap_or(0)
    }

    /// Classification of `uid0`.
    #[must_use]
    pub const fn kind(&self) -> UidKind {
        let first = self.first_byte();
        match self.size() {
            UidSize::Single | UidSize::Rfu => {
                if first == 0x08 {
                    UidKind::RandomId
                } else {
                    match first & 0x0F {
                        0x0F => UidKind::FixedNonUnique,
                        0x08 => UidKind::Rfu,
                        _ => UidKind::ProprietaryFixed,
                    }
                }
            }
            UidSize::Double | UidSize::Triple => UidKind::ManufacturerCoded {
                manufacturer: first,
            },
        }
    }

    /// Masked display form: the first `keep` bytes in hex, the rest as `**`,
    /// separated by `:`. `keep = 0` hides everything.
    #[must_use]
    pub const fn redacted(&self, keep: usize) -> RedactedUid<'_> {
        RedactedUid { uid: self, keep }
    }
}

impl fmt::Debug for Uid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Uid")
            .field("len", &self.len)
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// `Display` adapter returned by [`Uid::redacted`].
#[derive(Clone, Copy)]
pub struct RedactedUid<'a> {
    uid: &'a Uid,
    keep: usize,
}

impl fmt::Display for RedactedUid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.uid.as_bytes().iter().enumerate() {
            if i > 0 {
                f.write_str(":")?;
            }
            if i < self.keep {
                write!(f, "{byte:02X}")?;
            } else {
                f.write_str("**")?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for RedactedUid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// One anti-collision cascade level as returned by a reader: four UID CLn
/// bytes followed by the BCC. `Debug` is redacting.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CascadeLevel {
    uid_bytes: [u8; 4],
    bcc: u8,
}

impl CascadeLevel {
    /// Creates a level from its four UID CLn bytes and the received BCC.
    #[must_use]
    pub const fn new(uid_bytes: [u8; 4], bcc: u8) -> Self {
        Self { uid_bytes, bcc }
    }

    /// Creates a level from exactly 5 bytes (`CLn0..CLn3, BCC`).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidCascadeLevelLength`] if `bytes.len() != 5`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        match bytes {
            &[a, b, c, d, bcc] => Ok(Self::new([a, b, c, d], bcc)),
            _ => Err(Error::InvalidCascadeLevelLength { len: bytes.len() }),
        }
    }

    /// The four UID CLn bytes (may start with the cascade tag).
    #[must_use]
    pub const fn uid_bytes(&self) -> [u8; 4] {
        self.uid_bytes
    }

    /// The received BCC.
    #[must_use]
    pub const fn bcc(&self) -> u8 {
        self.bcc
    }

    /// BCC computed as the XOR of the four UID CLn bytes.
    #[must_use]
    pub const fn computed_bcc(&self) -> u8 {
        let [a, b, c, d] = self.uid_bytes;
        a ^ b ^ c ^ d
    }

    /// `true` when the received BCC matches the computed one.
    #[must_use]
    pub const fn bcc_valid(&self) -> bool {
        self.computed_bcc() == self.bcc
    }

    /// `true` when the first byte is the cascade tag 0x88.
    #[must_use]
    pub const fn has_cascade_tag(&self) -> bool {
        let [first, ..] = self.uid_bytes;
        first == CASCADE_TAG
    }
}

impl fmt::Debug for CascadeLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CascadeLevel")
            .field("cascade_tag", &self.has_cascade_tag())
            .field("bcc_valid", &self.bcc_valid())
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// Assembles a UID from 1–3 cascade levels: every non-final level must start
/// with the cascade tag and contributes its last three bytes; the final level
/// contributes all four. BCC values are not checked here (see
/// [`assess`](fn@crate::assess)).
///
/// # Errors
///
/// [`Error::InvalidCascadeLevelCount`] or [`Error::CascadeTagMissing`].
pub fn uid_from_cascade_levels(levels: &[CascadeLevel]) -> Result<Uid, Error> {
    let count = levels.len();
    if !(1..=3).contains(&count) {
        return Err(Error::InvalidCascadeLevelCount { count });
    }
    let mut buf = [0_u8; 10];
    let mut len = 0_usize;
    for (i, level) in levels.iter().enumerate() {
        let level_number = u8::try_from(i.saturating_add(1)).unwrap_or(u8::MAX);
        let [first, b1, b2, b3] = level.uid_bytes;
        let is_final = i.saturating_add(1) == count;
        let part: [Option<u8>; 4] = if is_final {
            [Some(first), Some(b1), Some(b2), Some(b3)]
        } else {
            if first != CASCADE_TAG {
                return Err(Error::CascadeTagMissing {
                    level: level_number,
                });
            }
            [Some(b1), Some(b2), Some(b3), None]
        };
        for byte in part.into_iter().flatten() {
            if let Some(slot) = buf.get_mut(len) {
                *slot = byte;
                len = len.saturating_add(1);
            }
        }
    }
    Uid::new(buf.get(..len).unwrap_or(&[]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn uid_lengths() {
        for len in [0_usize, 1, 3, 5, 6, 8, 9, 11] {
            let bytes = [0x11_u8; 11];
            assert_eq!(
                Uid::new(&bytes[..len]),
                Err(Error::InvalidUidLength { len }),
                "len {len}"
            );
        }
        assert_eq!(Uid::new(&[1, 2, 3, 4]).unwrap().size(), UidSize::Single);
        assert_eq!(Uid::new(&[0x04; 7]).unwrap().size(), UidSize::Double);
        assert_eq!(Uid::new(&[0x04; 10]).unwrap().size(), UidSize::Triple);
        assert_eq!(Uid::new(&[0x04; 10]).unwrap().as_bytes().len(), 10);
    }

    #[test]
    fn uid_kinds() {
        assert_eq!(Uid::new(&[0x08, 1, 2, 3]).unwrap().kind(), UidKind::RandomId);
        assert_eq!(Uid::new(&[0x1F, 1, 2, 3]).unwrap().kind(), UidKind::FixedNonUnique);
        assert_eq!(Uid::new(&[0x18, 1, 2, 3]).unwrap().kind(), UidKind::Rfu);
        assert_eq!(Uid::new(&[0x88, 1, 2, 3]).unwrap().kind(), UidKind::Rfu);
        assert_eq!(Uid::new(&[0x07, 1, 2, 3]).unwrap().kind(), UidKind::ProprietaryFixed);
        assert_eq!(Uid::new(&[0x09, 1, 2, 3]).unwrap().kind(), UidKind::ProprietaryFixed);
        assert_eq!(
            Uid::new(&[0x04, 1, 2, 3, 4, 5, 6]).unwrap().kind(),
            UidKind::ManufacturerCoded { manufacturer: 0x04 }
        );
    }

    #[test]
    fn final_level_first_byte() {
        let u = Uid::new(&[0, 1, 2, 3, 4, 5, 6]).unwrap();
        assert_eq!(u.final_level_first_byte(), 3);
        let u = Uid::new(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]).unwrap();
        assert_eq!(u.final_level_first_byte(), 6);
    }

    #[test]
    fn redaction() {
        let u = Uid::new(&[0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6]).unwrap();
        assert_eq!(format!("{}", u.redacted(1)), "04:**:**:**:**:**:**");
        assert_eq!(format!("{}", u.redacted(0)), "**:**:**:**:**:**:**");
        assert_eq!(format!("{}", u.redacted(99)), "04:A1:B2:C3:D4:E5:F6");
        let dbg = format!("{u:?}");
        assert!(!dbg.contains("A1") && !dbg.contains("161"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn bcc_computation() {
        // 0x88 ^ 0x04 ^ 0xA1 ^ 0xB2:
        // 0x88 ^ 0x04 = 0x8C; 0x8C ^ 0xA1 = 0x2D; 0x2D ^ 0xB2 = 0x9F.
        let l = CascadeLevel::new([0x88, 0x04, 0xA1, 0xB2], 0x9F);
        assert_eq!(l.computed_bcc(), 0x9F);
        assert!(l.bcc_valid());
        assert!(l.has_cascade_tag());
        assert!(!CascadeLevel::new([0x88, 0x04, 0xA1, 0xB2], 0x00).bcc_valid());
        assert!(!format!("{l:?}").contains("161"));
    }

    #[test]
    fn cascade_level_from_slice() {
        assert!(CascadeLevel::from_slice(&[1, 2, 3, 4, 4]).is_ok());
        assert_eq!(
            CascadeLevel::from_slice(&[1, 2, 3, 4]),
            Err(Error::InvalidCascadeLevelLength { len: 4 })
        );
        assert_eq!(
            CascadeLevel::from_slice(&[1, 2, 3, 4, 5, 6]),
            Err(Error::InvalidCascadeLevelLength { len: 6 })
        );
    }

    #[test]
    fn assemble_uids() {
        let single = [CascadeLevel::new([0x08, 0x11, 0x22, 0x33], 0)];
        assert_eq!(uid_from_cascade_levels(&single).unwrap().as_bytes(), &[0x08, 0x11, 0x22, 0x33]);

        let double = [
            CascadeLevel::new([0x88, 0x04, 0xA1, 0xB2], 0),
            CascadeLevel::new([0xC3, 0xD4, 0xE5, 0xF6], 0),
        ];
        assert_eq!(
            uid_from_cascade_levels(&double).unwrap().as_bytes(),
            &[0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6]
        );

        let triple = [
            CascadeLevel::new([0x88, 0x01, 0x02, 0x03], 0),
            CascadeLevel::new([0x88, 0x04, 0x05, 0x06], 0),
            CascadeLevel::new([0x07, 0x08, 0x09, 0x0A], 0),
        ];
        assert_eq!(uid_from_cascade_levels(&triple).unwrap().len(), 10);

        let missing_ct = [
            CascadeLevel::new([0x04, 0xA1, 0xB2, 0xC3], 0),
            CascadeLevel::new([0xC3, 0xD4, 0xE5, 0xF6], 0),
        ];
        assert_eq!(
            uid_from_cascade_levels(&missing_ct),
            Err(Error::CascadeTagMissing { level: 1 })
        );
        assert_eq!(
            uid_from_cascade_levels(&[]),
            Err(Error::InvalidCascadeLevelCount { count: 0 })
        );
        let four = [CascadeLevel::new([0x88, 0, 0, 0], 0); 4];
        assert_eq!(
            uid_from_cascade_levels(&four),
            Err(Error::InvalidCascadeLevelCount { count: 4 })
        );
    }
}
