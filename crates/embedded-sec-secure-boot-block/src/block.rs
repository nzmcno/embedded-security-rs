//! A single RSA Secure Boot v2 signature block (1216 bytes).
//!
//! Layout (ESP-IDF `esp32s3/rom/secure_boot.h`, `rsa_pss.h`; ESP-IDF Secure
//! Boot v2 guide, "Signature Block Format"):
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 1 | magic `0xE7` |
//! | 1 | 1 | version (`0x02` = RSA) |
//! | 2 | 2 | reserved (should be zero) |
//! | 4 | 32 | SHA-256 image digest |
//! | 36 | 384 | RSA modulus `n` |
//! | 420 | 4 | RSA exponent `e` (u32 LE) |
//! | 424 | 384 | precalculated `R⁻¹` (`rinv`) |
//! | 808 | 4 | precalculated `M′` (`mdash`, u32 LE) |
//! | 812 | 384 | RSA-PSS signature |
//! | 1196 | 4 | CRC32 of bytes 0..1196 (u32 LE) |
//! | 1200 | 16 | zero padding |
//!
//! Bytes 36..812 (776 bytes, the ROM's `ets_rsa_pubkey_t`) are the input to
//! the SHA-256 key digest stored in eFuse.

use core::fmt;

use crate::crc::crc32_iso_hdlc;
use crate::Error;

/// Size of one signature block.
pub const BLOCK_LEN: usize = 1216;
/// Number of leading bytes covered by the block CRC.
pub const CRC_COVERED_LEN: usize = 1196;
/// Secure Boot v2 signature block magic byte.
pub const MAGIC: u8 = 0xE7;
/// Version byte of an RSA-3072 Secure Boot v2 block.
pub const VERSION_RSA: u8 = 0x02;
/// Size of the public-key material (`n`, `e`, `R⁻¹`, `M′`).
pub const KEY_MATERIAL_LEN: usize = 776;
/// Size of the RSA modulus and signature fields.
pub const RSA_LEN: usize = 384;
/// Size of a SHA-256 digest.
pub const DIGEST_LEN: usize = 32;

const PADDING_LEN: usize = 16;

/// A structurally valid signature block: magic, version and CRC checked.
///
/// **This is not a verified signature.** Anyone can produce a block with a
/// correct CRC; authenticity requires RSA-PSS verification against a trusted
/// key (done by the chip ROM at boot, or by a verification crate on a host).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SignatureBlock<'a> {
    raw: &'a [u8; BLOCK_LEN],
    reserved: &'a [u8; 2],
    image_digest: &'a [u8; DIGEST_LEN],
    key_material: &'a [u8; KEY_MATERIAL_LEN],
    modulus: &'a [u8; RSA_LEN],
    exponent: &'a [u8; 4],
    r_inverse: &'a [u8; RSA_LEN],
    m_prime: &'a [u8; 4],
    signature: &'a [u8; RSA_LEN],
    crc: &'a [u8; 4],
    padding: &'a [u8; PADDING_LEN],
}

/// Splits `N` bytes off the front of `rest`.
fn take<'a, const N: usize>(rest: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let current: &'a [u8] = *rest;
    let (head, tail) = current.split_first_chunk::<N>()?;
    *rest = tail;
    Some(head)
}

impl<'a> SignatureBlock<'a> {
    /// Parses the first [`BLOCK_LEN`] bytes of `bytes`; extra bytes are ignored.
    ///
    /// Checks, in order: length, magic (`0xE7`), version (`0x02`), CRC.
    /// Non-zero reserved or padding bytes are accepted (the ROM ignores them)
    /// and reported by [`SignatureBlock::reserved_is_zero`] /
    /// [`SignatureBlock::padding_is_zero`].
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`], [`Error::BadMagic`], [`Error::UnsupportedVersion`]
    /// or [`Error::CrcMismatch`].
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let truncated = Error::Truncated {
            needed: BLOCK_LEN,
            available: bytes.len(),
        };
        let (raw, _) = bytes.split_first_chunk::<BLOCK_LEN>().ok_or(truncated)?;

        let mut rest: &'a [u8] = raw;
        let [magic] = *take::<1>(&mut rest).ok_or(truncated)?;
        let [version] = *take::<1>(&mut rest).ok_or(truncated)?;
        let reserved = take::<2>(&mut rest).ok_or(truncated)?;
        let image_digest = take::<DIGEST_LEN>(&mut rest).ok_or(truncated)?;
        let key_material = take::<KEY_MATERIAL_LEN>(&mut rest).ok_or(truncated)?;
        let signature = take::<RSA_LEN>(&mut rest).ok_or(truncated)?;
        let crc = take::<4>(&mut rest).ok_or(truncated)?;
        let padding = take::<PADDING_LEN>(&mut rest).ok_or(truncated)?;

        let mut key_rest: &'a [u8] = key_material;
        let modulus = take::<RSA_LEN>(&mut key_rest).ok_or(truncated)?;
        let exponent = take::<4>(&mut key_rest).ok_or(truncated)?;
        let r_inverse = take::<RSA_LEN>(&mut key_rest).ok_or(truncated)?;
        let m_prime = take::<4>(&mut key_rest).ok_or(truncated)?;

        if magic != MAGIC {
            return Err(Error::BadMagic(magic));
        }
        if version != VERSION_RSA {
            return Err(Error::UnsupportedVersion(version));
        }
        let covered = raw.get(..CRC_COVERED_LEN).ok_or(truncated)?;
        let computed = crc32_iso_hdlc(covered);
        let stored = u32::from_le_bytes(*crc);
        if computed != stored {
            return Err(Error::CrcMismatch { stored, computed });
        }

        Ok(Self {
            raw,
            reserved,
            image_digest,
            key_material,
            modulus,
            exponent,
            r_inverse,
            m_prime,
            signature,
            crc,
            padding,
        })
    }

    /// Version byte (always [`VERSION_RSA`] for a parsed block).
    #[must_use]
    pub fn version(&self) -> u8 {
        VERSION_RSA
    }

    /// `true` if the two reserved bytes are zero, as the format requires.
    #[must_use]
    pub fn reserved_is_zero(&self) -> bool {
        self.reserved.iter().all(|&b| b == 0)
    }

    /// `true` if the 16 trailing padding bytes are zero.
    #[must_use]
    pub fn padding_is_zero(&self) -> bool {
        self.padding.iter().all(|&b| b == 0)
    }

    /// SHA-256 digest of the image content the block claims to sign.
    #[must_use]
    pub fn image_digest(&self) -> &'a [u8; DIGEST_LEN] {
        self.image_digest
    }

    /// Compares the claimed image digest with one computed by the caller.
    ///
    /// Digests are public values, so a plain comparison is used.
    #[must_use]
    pub fn image_digest_matches(&self, computed: &[u8; DIGEST_LEN]) -> bool {
        self.image_digest == computed
    }

    /// RSA modulus bytes exactly as stored (word order as consumed by the ROM;
    /// not interpreted here).
    #[must_use]
    pub fn rsa_modulus(&self) -> &'a [u8; RSA_LEN] {
        self.modulus
    }

    /// RSA public exponent (little-endian `u32`).
    #[must_use]
    pub fn rsa_exponent(&self) -> u32 {
        u32::from_le_bytes(*self.exponent)
    }

    /// Precalculated `R⁻¹` bytes as stored.
    #[must_use]
    pub fn rsa_r_inverse(&self) -> &'a [u8; RSA_LEN] {
        self.r_inverse
    }

    /// Precalculated `M′` (little-endian `u32`).
    #[must_use]
    pub fn rsa_m_prime(&self) -> u32 {
        u32::from_le_bytes(*self.m_prime)
    }

    /// RSA-PSS signature bytes as stored.
    #[must_use]
    pub fn signature(&self) -> &'a [u8; RSA_LEN] {
        self.signature
    }

    /// CRC32 stored in the block (equal to the computed one for a parsed block).
    #[must_use]
    pub fn stored_crc(&self) -> u32 {
        u32::from_le_bytes(*self.crc)
    }

    /// Public-key material (bytes 36..812): the input of the eFuse key digest.
    #[must_use]
    pub fn key_material(&self) -> &'a [u8; KEY_MATERIAL_LEN] {
        self.key_material
    }

    /// The whole 1216-byte block.
    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8; BLOCK_LEN] {
        self.raw
    }

    /// SHA-256 over [`SignatureBlock::key_material`], i.e. the value ESP-IDF
    /// compares with (or burns into) the eFuse secure boot key digest.
    #[cfg(feature = "sha2")]
    #[must_use]
    pub fn key_digest(&self) -> [u8; DIGEST_LEN] {
        use sha2::{Digest, Sha256};
        Sha256::digest(self.key_material.as_slice()).into()
    }
}

impl fmt::Debug for SignatureBlock<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Public data, but 1216 bytes are not useful in logs: show a summary.
        struct Prefix<'b>(&'b [u8]);
        impl fmt::Debug for Prefix<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                for b in self.0 {
                    write!(f, "{b:02x}")?;
                }
                f.write_str("..")
            }
        }
        f.debug_struct("SignatureBlock")
            .field("version", &self.version())
            .field("crc", &format_args!("0x{:08x}", self.stored_crc()))
            .field("image_digest", &Prefix(self.image_digest.get(..4).unwrap_or(&[])))
            .field("rsa_exponent", &self.rsa_exponent())
            .field("reserved_is_zero", &self.reserved_is_zero())
            .field("padding_is_zero", &self.padding_is_zero())
            .finish()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::vec::Vec;

    /// Builds a synthetic, structurally valid block with recognisable field
    /// patterns. Not a real key or signature.
    pub(crate) fn synthetic_block() -> [u8; BLOCK_LEN] {
        let mut b = [0u8; BLOCK_LEN];
        b[0] = MAGIC;
        b[1] = VERSION_RSA;
        b[4..36].fill(0x11); // image digest
        b[36..420].fill(0x22); // modulus
        b[420..424].copy_from_slice(&65_537u32.to_le_bytes()); // exponent
        b[424..808].fill(0x33); // R^-1
        b[808..812].copy_from_slice(&0x1234_5678u32.to_le_bytes()); // M'
        b[812..1196].fill(0x44); // signature
        let crc = crc32_iso_hdlc(&b[..CRC_COVERED_LEN]);
        b[1196..1200].copy_from_slice(&crc.to_le_bytes());
        b
    }

    fn reseal(b: &mut [u8; BLOCK_LEN]) {
        let crc = crc32_iso_hdlc(&b[..CRC_COVERED_LEN]);
        b[1196..1200].copy_from_slice(&crc.to_le_bytes());
    }

    #[test]
    fn fields_at_documented_offsets() {
        let raw = synthetic_block();
        let blk = SignatureBlock::parse(&raw).unwrap();
        assert_eq!(blk.version(), 2);
        assert!(blk.reserved_is_zero());
        assert!(blk.padding_is_zero());
        assert_eq!(blk.image_digest(), &[0x11; 32]);
        assert_eq!(blk.rsa_modulus(), &[0x22; 384]);
        assert_eq!(blk.rsa_exponent(), 65_537);
        assert_eq!(blk.rsa_r_inverse(), &[0x33; 384]);
        assert_eq!(blk.rsa_m_prime(), 0x1234_5678);
        assert_eq!(blk.signature(), &[0x44; 384]);
        assert_eq!(&blk.key_material()[..], &raw[36..812]);
        assert_eq!(blk.stored_crc(), crc32_iso_hdlc(&raw[..1196]));
        assert_eq!(blk.as_bytes(), &raw);
        assert!(blk.image_digest_matches(&[0x11; 32]));
        assert!(!blk.image_digest_matches(&[0x12; 32]));
    }

    #[test]
    fn length_boundaries() {
        let raw = synthetic_block();
        assert_eq!(
            SignatureBlock::parse(&raw[..BLOCK_LEN - 1]),
            Err(Error::Truncated { needed: BLOCK_LEN, available: BLOCK_LEN - 1 })
        );
        assert_eq!(
            SignatureBlock::parse(&[]),
            Err(Error::Truncated { needed: BLOCK_LEN, available: 0 })
        );
        let mut longer: Vec<u8> = raw.to_vec();
        longer.push(0xAB);
        assert!(SignatureBlock::parse(&longer).is_ok());
    }

    #[test]
    fn magic_and_version_checked_before_crc() {
        let mut raw = synthetic_block();
        raw[0] = 0xE8;
        assert_eq!(SignatureBlock::parse(&raw), Err(Error::BadMagic(0xE8)));
        let mut raw = synthetic_block();
        raw[1] = 0x03;
        reseal(&mut raw);
        assert_eq!(SignatureBlock::parse(&raw), Err(Error::UnsupportedVersion(3)));
        let erased = [0xFFu8; BLOCK_LEN];
        assert_eq!(SignatureBlock::parse(&erased), Err(Error::BadMagic(0xFF)));
    }

    #[test]
    fn any_flip_in_crc_range_is_rejected() {
        let good = synthetic_block();
        for i in 2..CRC_COVERED_LEN {
            let mut raw = good;
            raw[i] ^= 0x01;
            assert!(
                matches!(SignatureBlock::parse(&raw), Err(Error::CrcMismatch { .. })),
                "offset {i}"
            );
        }
        // Flipping the CRC itself is also a mismatch.
        let mut raw = good;
        raw[1199] ^= 0x80;
        assert!(matches!(SignatureBlock::parse(&raw), Err(Error::CrcMismatch { .. })));
    }

    #[test]
    fn nonzero_reserved_and_padding_are_reported_not_rejected() {
        let mut raw = synthetic_block();
        raw[2] = 1;
        reseal(&mut raw);
        raw[1210] = 7; // padding is outside the CRC range
        let blk = SignatureBlock::parse(&raw).unwrap();
        assert!(!blk.reserved_is_zero());
        assert!(!blk.padding_is_zero());
    }

    #[test]
    fn debug_is_a_summary() {
        let raw = synthetic_block();
        let blk = SignatureBlock::parse(&raw).unwrap();
        let s = std::format!("{blk:?}");
        assert!(s.contains("11111111.."));
        // The 384-byte modulus (0x22 pattern) is not dumped.
        assert!(!s.contains("222222222222"));
    }
}
