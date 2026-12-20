//! Byte-layout helpers that encode **existing** big-endian key and signature
//! values into an ESP Secure Boot v2 block (little-endian fields + CRC).
//!
//! These do not sign anything and handle no private key: the signature must
//! already exist (e.g. a published known-answer vector, or a signature produced
//! by an HSM in big-endian form). They exist to (a) build test fixtures from
//! standard big-endian vectors and (b) document the byte-order conversion that
//! ESP-IDF undoes in `secure_boot_rsa_signature.c` L121–130 / L166–169 and
//! `secure_boot_ecdsa_signature.c` L74–79 / L95–100 @ v6.1.1.
//!
//! Reserved bytes and padding are zero; the CRC is computed over bytes 0..1196
//! and stored little-endian at offset 1196.

use crate::crc::crc32_iso_hdlc;
use crate::layout::{
    BLOCK_LEN, CRC_COVERED_LEN, CURVE_ID_P256, DIGEST_LEN, MAGIC, OFF_CRC, OFF_ECDSA_CURVE,
    OFF_ECDSA_R, OFF_ECDSA_S, OFF_ECDSA_X, OFF_ECDSA_Y, OFF_IMAGE_DIGEST, OFF_KEY,
    OFF_RSA_EXPONENT, OFF_RSA_M_PRIME, OFF_RSA_R, OFF_RSA_SIGNATURE, OFF_VERSION,
    P256_SCALAR_LEN, RSA_LEN, VERSION_ECDSA, VERSION_RSA,
};

/// Big-endian inputs of an RSA-3072 block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaBlockParts<'a> {
    /// SHA-256 image digest (stored as is).
    pub image_digest: &'a [u8; DIGEST_LEN],
    /// Modulus `N`, big-endian (stored reversed).
    pub modulus_be: &'a [u8; RSA_LEN],
    /// Public exponent (stored as u32 little-endian).
    pub exponent: u32,
    /// Precomputed `R` (`2^6144 mod N`), big-endian (stored reversed). Only
    /// consulted by the ROM and by `VerifyOptions::check_rsa_precomputed`.
    pub r_be: &'a [u8; RSA_LEN],
    /// Precomputed `M'` (`-N^-1 mod 2^32`), stored as u32 little-endian.
    pub m_prime: u32,
    /// RSA-PSS signature, big-endian as produced by RFC 8017 I2OSP (stored reversed).
    pub signature_be: &'a [u8; RSA_LEN],
}

/// Big-endian inputs of an ECDSA P-256 block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcdsaP256BlockParts<'a> {
    /// SHA-256 image digest (stored as is).
    pub image_digest: &'a [u8; DIGEST_LEN],
    /// Public key X coordinate, big-endian (stored reversed).
    pub x_be: &'a [u8; P256_SCALAR_LEN],
    /// Public key Y coordinate, big-endian (stored reversed).
    pub y_be: &'a [u8; P256_SCALAR_LEN],
    /// Signature r, big-endian (stored reversed).
    pub r_be: &'a [u8; P256_SCALAR_LEN],
    /// Signature s, big-endian (stored reversed).
    pub s_be: &'a [u8; P256_SCALAR_LEN],
}

/// Writes `src` at `offset`; out-of-range writes are skipped (offsets are constants).
fn put(block: &mut [u8; BLOCK_LEN], offset: usize, src: &[u8]) {
    let Some(end) = offset.checked_add(src.len()) else {
        return;
    };
    if let Some(dst) = block.get_mut(offset..end) {
        dst.copy_from_slice(src);
    }
}

/// Writes `src` at `offset` in reverse byte order (big-endian -> little-endian).
fn put_reversed(block: &mut [u8; BLOCK_LEN], offset: usize, src: &[u8]) {
    let Some(end) = offset.checked_add(src.len()) else {
        return;
    };
    if let Some(dst) = block.get_mut(offset..end) {
        for (d, s) in dst.iter_mut().zip(src.iter().rev()) {
            *d = *s;
        }
    }
}

/// Computes the CRC over bytes 0..1196 and stores it little-endian at 1196.
fn seal(block: &mut [u8; BLOCK_LEN]) {
    let crc = match block.first_chunk::<CRC_COVERED_LEN>() {
        Some(covered) => crc32_iso_hdlc(covered),
        None => return,
    };
    put(block, OFF_CRC, &crc.to_le_bytes());
}

/// Encodes an RSA-3072 Secure Boot v2 block (version `0x02`).
#[must_use]
pub fn assemble_rsa_block(parts: &RsaBlockParts<'_>) -> [u8; BLOCK_LEN] {
    let mut block = [0u8; BLOCK_LEN];
    put(&mut block, 0, &[MAGIC]);
    put(&mut block, OFF_VERSION, &[VERSION_RSA]);
    put(&mut block, OFF_IMAGE_DIGEST, parts.image_digest);
    put_reversed(&mut block, OFF_KEY, parts.modulus_be);
    put(&mut block, OFF_RSA_EXPONENT, &parts.exponent.to_le_bytes());
    put_reversed(&mut block, OFF_RSA_R, parts.r_be);
    put(&mut block, OFF_RSA_M_PRIME, &parts.m_prime.to_le_bytes());
    put_reversed(&mut block, OFF_RSA_SIGNATURE, parts.signature_be);
    seal(&mut block);
    block
}

/// Encodes an ECDSA P-256 Secure Boot v2 block (version `0x03`, curve id `2`).
#[must_use]
pub fn assemble_ecdsa_p256_block(parts: &EcdsaP256BlockParts<'_>) -> [u8; BLOCK_LEN] {
    let mut block = [0u8; BLOCK_LEN];
    put(&mut block, 0, &[MAGIC]);
    put(&mut block, OFF_VERSION, &[VERSION_ECDSA]);
    put(&mut block, OFF_IMAGE_DIGEST, parts.image_digest);
    put(&mut block, OFF_ECDSA_CURVE, &[CURVE_ID_P256]);
    put_reversed(&mut block, OFF_ECDSA_X, parts.x_be);
    put_reversed(&mut block, OFF_ECDSA_Y, parts.y_be);
    put_reversed(&mut block, OFF_ECDSA_R, parts.r_be);
    put_reversed(&mut block, OFF_ECDSA_S, parts.s_be);
    seal(&mut block);
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counting<const N: usize>() -> [u8; N] {
        let mut a = [0u8; N];
        for (i, b) in a.iter_mut().enumerate() {
            *b = (i % 256) as u8;
        }
        a
    }

    #[test]
    fn rsa_fields_are_reversed_and_crc_valid() {
        let n: [u8; 384] = counting();
        let r = [0xA5u8; 384];
        let sig: [u8; 384] = counting();
        let block = assemble_rsa_block(&RsaBlockParts {
            image_digest: &[7u8; 32],
            modulus_be: &n,
            exponent: 65_537,
            r_be: &r,
            m_prime: 0xDEAD_BEEF,
            signature_be: &sig,
        });
        assert_eq!(block[0], 0xE7);
        assert_eq!(block[1], 0x02);
        assert_eq!(&block[2..4], &[0, 0]);
        assert_eq!(&block[4..36], &[7u8; 32]);
        // Big-endian n[0] (most significant) lands at the last LE position.
        assert_eq!(block[36], n[383]);
        assert_eq!(block[36 + 383], n[0]);
        assert_eq!(&block[420..424], &[0x01, 0x00, 0x01, 0x00]);
        assert_eq!(&block[808..812], &0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(block[812], sig[383]);
        assert_eq!(block[1195], sig[0]);
        let crc = u32::from_le_bytes([block[1196], block[1197], block[1198], block[1199]]);
        assert_eq!(crc, crc32_iso_hdlc(&block[..1196]));
        assert_eq!(&block[1200..], &[0u8; 16]);
    }

    #[test]
    fn ecdsa_fields_are_reversed_and_crc_valid() {
        let x: [u8; 32] = counting();
        let block = assemble_ecdsa_p256_block(&EcdsaP256BlockParts {
            image_digest: &[1u8; 32],
            x_be: &x,
            y_be: &[2u8; 32],
            r_be: &[3u8; 32],
            s_be: &[4u8; 32],
        });
        assert_eq!(block[1], 0x03);
        assert_eq!(block[36], 2);
        assert_eq!(block[37], x[31]);
        assert_eq!(block[68], x[0]);
        assert_eq!(&block[69..101], &[2u8; 32]);
        assert_eq!(&block[101..133], &[3u8; 32]);
        assert_eq!(&block[133..165], &[4u8; 32]);
        assert!(block[165..1196].iter().all(|&b| b == 0));
        let crc = u32::from_le_bytes([block[1196], block[1197], block[1198], block[1199]]);
        assert_eq!(crc, crc32_iso_hdlc(&block[..1196]));
    }
}
