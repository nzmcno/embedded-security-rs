//! Secure Boot v2 signature block layout and minimal field extraction.
//!
//! RSA block (version `0x02`), ESP-IDF `esp32s3/rom/secure_boot.h` and
//! `rsa_pss.h` @ v6.1.1; same offsets as `embedded-sec-secure-boot-block`
//! (`src/block.rs`):
//!
//! | Offset | Size | Field | Byte order |
//! |---|---|---|---|
//! | 0 | 1 | magic `0xE7` | |
//! | 1 | 1 | version `0x02` | |
//! | 2 | 2 | reserved | |
//! | 4 | 32 | SHA-256 image digest | |
//! | 36 | 384 | modulus `N` | little-endian |
//! | 420 | 4 | exponent `e` | u32 LE |
//! | 424 | 384 | precomputed `R` (`rinv`) | little-endian (assumed) |
//! | 808 | 4 | precomputed `M'` (`mdash`) | u32 LE |
//! | 812 | 384 | RSA-PSS signature | little-endian |
//! | 1196 | 4 | CRC-32/ISO-HDLC of 0..1196 | u32 LE |
//! | 1200 | 16 | zero padding | |
//!
//! ECDSA block (version `0x03`), ESP-IDF `esp32c6/rom/secure_boot.h` L89–107
//! @ v6.1.1 (packed struct):
//!
//! | Offset | Size | Field | Byte order |
//! |---|---|---|---|
//! | 36 | 1 | curve id (`1` = P-192, `2` = P-256) | |
//! | 37 | 32 | public key X | little-endian |
//! | 69 | 32 | public key Y | little-endian |
//! | 101 | 32 | signature r | little-endian |
//! | 133 | 32 | signature s | little-endian |
//! | 165 | 1031 | reserved | |
//! | 1196 | 4 | CRC (covers 0..1196 regardless of version) | u32 LE |
//!
//! Little-endian storage of `N`, the RSA signature, X, Y, r and s is taken
//! from ESP-IDF `secure_boot_rsa_signature.c` L121–130 / L166–169 and
//! `secure_boot_ecdsa_signature.c` L74–79 / L95–100 @ v6.1.1, which reverse
//! these fields into big-endian before calling PSA Crypto.

use core::fmt;

use crate::crc::crc32_iso_hdlc;
use crate::Error;

/// Size of one signature block.
pub const BLOCK_LEN: usize = 1216;
/// Number of leading bytes covered by the block CRC.
pub const CRC_COVERED_LEN: usize = 1196;
/// Secure Boot v2 signature block magic byte.
pub const MAGIC: u8 = 0xE7;
/// Version byte of an RSA-3072 Secure Boot v2 block (`ESP_SECURE_BOOT_V2_RSA`).
pub const VERSION_RSA: u8 = 0x02;
/// Version byte of an ECDSA Secure Boot v2 block (`ESP_SECURE_BOOT_V2_ECDSA`).
pub const VERSION_ECDSA: u8 = 0x03;
/// ECDSA curve id for NIST P-192 (`ECDSA_CURVE_P192`; not supported here).
pub const CURVE_ID_P192: u8 = 1;
/// ECDSA curve id for NIST P-256 (`ECDSA_CURVE_P256`).
pub const CURVE_ID_P256: u8 = 2;
/// Size of a SHA-256 digest.
pub const DIGEST_LEN: usize = 32;
/// Size of the RSA modulus, precomputed `R` and signature fields.
pub const RSA_LEN: usize = 384;
/// Bit length of the only supported RSA modulus.
pub const RSA_MODULUS_BITS: u32 = 3072;
/// Size of the RSA public-key material hashed into the eFuse key digest (36..812).
pub const RSA_KEY_MATERIAL_LEN: usize = 776;
/// Size of the ECDSA public-key material hashed into the eFuse key digest (36..101).
pub const ECDSA_KEY_MATERIAL_LEN: usize = 65;
/// Size of one P-256 coordinate or signature scalar.
pub const P256_SCALAR_LEN: usize = 32;
/// Number of signature blocks in a signature sector.
pub const MAX_BLOCKS: usize = 3;
/// Bytes of the signature sector occupied by the three blocks (3 × 1216).
pub const SIGNATURE_AREA_LEN: usize = MAX_BLOCKS * BLOCK_LEN;
/// Flash sector size; the hashed image content is padded to a multiple of it
/// (`ALIGN_UP(length, FLASH_SECTOR_SIZE)`, `secure_boot_signatures_bootloader.c` L33–34).
pub const SECTOR_ALIGN: usize = 4096;

pub(crate) const OFF_VERSION: usize = 1;
pub(crate) const OFF_IMAGE_DIGEST: usize = 4;
pub(crate) const OFF_KEY: usize = 36;
pub(crate) const OFF_RSA_EXPONENT: usize = 420;
pub(crate) const OFF_RSA_R: usize = 424;
pub(crate) const OFF_RSA_M_PRIME: usize = 808;
pub(crate) const OFF_RSA_SIGNATURE: usize = 812;
pub(crate) const OFF_ECDSA_CURVE: usize = 36;
pub(crate) const OFF_ECDSA_X: usize = 37;
pub(crate) const OFF_ECDSA_Y: usize = 69;
pub(crate) const OFF_ECDSA_R: usize = 101;
pub(crate) const OFF_ECDSA_S: usize = 133;
pub(crate) const OFF_CRC: usize = 1196;

/// Signature scheme of a Secure Boot v2 block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scheme {
    /// Version `0x02`: RSA-3072, RSASSA-PSS, SHA-256, MGF1-SHA-256, salt 32.
    Rsa3072Pss,
    /// Version `0x03`, curve id `2`: ECDSA over NIST P-256 with SHA-256 image digest.
    EcdsaP256,
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rsa3072Pss => f.write_str("RSA-3072-PSS"),
            Self::EcdsaP256 => f.write_str("ECDSA P-256"),
        }
    }
}

/// Borrowed RSA fields of a structurally valid block (raw, as stored).
#[cfg_attr(not(feature = "rsa"), allow(dead_code))]
pub(crate) struct RsaFields<'a> {
    pub(crate) image_digest: &'a [u8; DIGEST_LEN],
    pub(crate) key_material: &'a [u8; RSA_KEY_MATERIAL_LEN],
    pub(crate) modulus_le: &'a [u8; RSA_LEN],
    pub(crate) exponent: u32,
    pub(crate) r_le: &'a [u8; RSA_LEN],
    pub(crate) m_prime: u32,
    pub(crate) signature_le: &'a [u8; RSA_LEN],
}

/// Borrowed ECDSA fields of a structurally valid block (raw, as stored).
#[cfg_attr(not(feature = "ecdsa"), allow(dead_code))]
pub(crate) struct EcdsaFields<'a> {
    pub(crate) image_digest: &'a [u8; DIGEST_LEN],
    pub(crate) key_material: &'a [u8; ECDSA_KEY_MATERIAL_LEN],
    pub(crate) curve_id: u8,
    pub(crate) x_le: &'a [u8; P256_SCALAR_LEN],
    pub(crate) y_le: &'a [u8; P256_SCALAR_LEN],
    pub(crate) r_le: &'a [u8; P256_SCALAR_LEN],
    pub(crate) s_le: &'a [u8; P256_SCALAR_LEN],
}

/// Fields of a block that passed the magic, CRC and version checks.
pub(crate) enum Fields<'a> {
    Rsa(RsaFields<'a>),
    Ecdsa(EcdsaFields<'a>),
}

/// Returns the `N` bytes at `offset`.
///
/// All call sites use constant offsets inside `BLOCK_LEN`, so the error path is
/// unreachable; it exists only to avoid any panicking index.
fn field<'a, const N: usize>(
    block: &'a [u8; BLOCK_LEN],
    offset: usize,
) -> Result<&'a [u8; N], Error> {
    block
        .get(offset..)
        .and_then(|tail| tail.first_chunk::<N>())
        .ok_or(Error::Truncated {
            needed: BLOCK_LEN,
            available: BLOCK_LEN,
        })
}

fn field_u32_le(block: &[u8; BLOCK_LEN], offset: usize) -> Result<u32, Error> {
    field::<4>(block, offset).map(|b| u32::from_le_bytes(*b))
}

fn field_u8(block: &[u8; BLOCK_LEN], offset: usize) -> Result<u8, Error> {
    field::<1>(block, offset).map(|b| b[0])
}

/// Checks magic, CRC and version (the ESP-IDF `validate_signature_block`
/// order: magic and CRC, then scheme) and extracts the scheme's fields.
///
/// The ECDSA curve id is extracted but **not** checked here, so key digests can
/// still be computed for P-192 blocks; verification rejects them.
pub(crate) fn parse(block: &[u8; BLOCK_LEN]) -> Result<Fields<'_>, Error> {
    let magic = field_u8(block, 0)?;
    if magic != MAGIC {
        return Err(Error::BadMagic(magic));
    }
    let covered = field::<CRC_COVERED_LEN>(block, 0)?;
    let computed = crc32_iso_hdlc(covered);
    let stored = field_u32_le(block, OFF_CRC)?;
    if computed != stored {
        return Err(Error::CrcMismatch { stored, computed });
    }
    let image_digest = field::<DIGEST_LEN>(block, OFF_IMAGE_DIGEST)?;
    match field_u8(block, OFF_VERSION)? {
        VERSION_RSA => Ok(Fields::Rsa(RsaFields {
            image_digest,
            key_material: field::<RSA_KEY_MATERIAL_LEN>(block, OFF_KEY)?,
            modulus_le: field::<RSA_LEN>(block, OFF_KEY)?,
            exponent: field_u32_le(block, OFF_RSA_EXPONENT)?,
            r_le: field::<RSA_LEN>(block, OFF_RSA_R)?,
            m_prime: field_u32_le(block, OFF_RSA_M_PRIME)?,
            signature_le: field::<RSA_LEN>(block, OFF_RSA_SIGNATURE)?,
        })),
        VERSION_ECDSA => Ok(Fields::Ecdsa(EcdsaFields {
            image_digest,
            key_material: field::<ECDSA_KEY_MATERIAL_LEN>(block, OFF_KEY)?,
            curve_id: field_u8(block, OFF_ECDSA_CURVE)?,
            x_le: field::<P256_SCALAR_LEN>(block, OFF_ECDSA_X)?,
            y_le: field::<P256_SCALAR_LEN>(block, OFF_ECDSA_Y)?,
            r_le: field::<P256_SCALAR_LEN>(block, OFF_ECDSA_R)?,
            s_le: field::<P256_SCALAR_LEN>(block, OFF_ECDSA_S)?,
        })),
        other => Err(Error::UnsupportedVersion(other)),
    }
}

/// Copies `src` into a new array in reverse byte order (little- <-> big-endian).
#[cfg_attr(not(any(feature = "rsa", feature = "ecdsa")), allow(dead_code))]
pub(crate) fn reversed<const N: usize>(src: &[u8; N]) -> [u8; N] {
    let mut out = *src;
    out.reverse();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed(mut b: [u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        let crc = crc32_iso_hdlc(&b[..CRC_COVERED_LEN]);
        b[OFF_CRC..OFF_CRC + 4].copy_from_slice(&crc.to_le_bytes());
        b
    }

    fn rsa_pattern() -> [u8; BLOCK_LEN] {
        let mut b = [0u8; BLOCK_LEN];
        b[0] = MAGIC;
        b[1] = VERSION_RSA;
        b[4..36].fill(0x11);
        b[36..420].fill(0x22);
        b[420..424].copy_from_slice(&65_537u32.to_le_bytes());
        b[424..808].fill(0x33);
        b[808..812].copy_from_slice(&0x0102_0304u32.to_le_bytes());
        b[812..1196].fill(0x44);
        sealed(b)
    }

    #[test]
    fn offsets_add_up() {
        assert_eq!(OFF_KEY + RSA_LEN, OFF_RSA_EXPONENT);
        assert_eq!(OFF_RSA_EXPONENT + 4, OFF_RSA_R);
        assert_eq!(OFF_RSA_R + RSA_LEN, OFF_RSA_M_PRIME);
        assert_eq!(OFF_RSA_M_PRIME + 4, OFF_RSA_SIGNATURE);
        assert_eq!(OFF_RSA_SIGNATURE + RSA_LEN, OFF_CRC);
        assert_eq!(OFF_KEY + RSA_KEY_MATERIAL_LEN, OFF_RSA_SIGNATURE);
        assert_eq!(OFF_ECDSA_X + 2 * P256_SCALAR_LEN, OFF_ECDSA_R);
        assert_eq!(OFF_ECDSA_CURVE + ECDSA_KEY_MATERIAL_LEN, OFF_ECDSA_R);
        assert_eq!(OFF_ECDSA_S + P256_SCALAR_LEN + 1031, OFF_CRC);
        assert_eq!(OFF_CRC + 4 + 16, BLOCK_LEN);
    }

    #[test]
    fn rsa_fields_at_documented_offsets() {
        let raw = rsa_pattern();
        let Ok(Fields::Rsa(f)) = parse(&raw) else {
            panic!("expected RSA fields");
        };
        assert_eq!(f.image_digest, &[0x11; 32]);
        assert_eq!(f.modulus_le, &[0x22; 384]);
        assert_eq!(f.exponent, 65_537);
        assert_eq!(f.r_le, &[0x33; 384]);
        assert_eq!(f.m_prime, 0x0102_0304);
        assert_eq!(f.signature_le, &[0x44; 384]);
        assert_eq!(&f.key_material[..], &raw[36..812]);
    }

    #[test]
    fn ecdsa_fields_at_documented_offsets() {
        let mut b = [0u8; BLOCK_LEN];
        b[0] = MAGIC;
        b[1] = VERSION_ECDSA;
        b[36] = CURVE_ID_P256;
        b[37..69].fill(0x55);
        b[69..101].fill(0x66);
        b[101..133].fill(0x77);
        b[133..165].fill(0x88);
        let raw = sealed(b);
        let Ok(Fields::Ecdsa(f)) = parse(&raw) else {
            panic!("expected ECDSA fields");
        };
        assert_eq!(f.curve_id, 2);
        assert_eq!(f.x_le, &[0x55; 32]);
        assert_eq!(f.y_le, &[0x66; 32]);
        assert_eq!(f.r_le, &[0x77; 32]);
        assert_eq!(f.s_le, &[0x88; 32]);
        assert_eq!(&f.key_material[..], &raw[36..101]);
    }

    #[test]
    fn check_order_magic_crc_version() {
        let mut raw = rsa_pattern();
        raw[0] = 0xE8;
        assert!(matches!(parse(&raw), Err(Error::BadMagic(0xE8))));

        // Wrong version with a stale CRC: CRC is reported first (ESP-IDF order).
        let mut raw = rsa_pattern();
        raw[1] = 0x07;
        assert!(matches!(parse(&raw), Err(Error::CrcMismatch { .. })));
        let raw = sealed(raw);
        assert!(matches!(parse(&raw), Err(Error::UnsupportedVersion(0x07))));

        let erased = [0xFFu8; BLOCK_LEN];
        assert!(matches!(parse(&erased), Err(Error::BadMagic(0xFF))));
    }

    #[test]
    fn padding_outside_crc_is_ignored() {
        let mut raw = rsa_pattern();
        raw[1210] = 0x5A;
        assert!(parse(&raw).is_ok());
    }

    #[test]
    fn reversed_round_trip() {
        let a = [1u8, 2, 3, 4];
        assert_eq!(reversed(&a), [4, 3, 2, 1]);
        assert_eq!(reversed(&reversed(&a)), a);
    }
}
