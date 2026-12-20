//! RSA-3072 RSASSA-PSS verification (SHA-256, MGF1-SHA-256, salt 32) via the
//! RustCrypto `rsa` crate 0.9.10.
//!
//! Parameters: ESP-IDF Secure Boot v2 guide, "Signature Block Format" (salt
//! length 32, MGF1, SHA-256) and `secure_boot_rsa_signature.c` L172–174 @ v6.1.1
//! (`PSA_ALG_RSA_PSS(PSA_ALG_SHA_256)` over the 32-byte image digest; PSA
//! requires salt length = hash length when verifying).
//!
//! The image digest is passed as the PSS `mHash` through
//! `signature::hazmat::PrehashVerifier::verify_prehash` on
//! `rsa::pss::VerifyingKey<Sha256>` (salt length 32). This module adds no
//! cryptography: it converts the ESP little-endian fields to the big-endian
//! integers RFC 8017 uses and applies size/exponent policy.
//!
//! `rsa` 0.9 is affected by RUSTSEC-2023-0071 (Marvin timing attack), which
//! concerns **private-key** operations; only public-key verification is used here.

use rsa::pss::{Signature, VerifyingKey};
use rsa::signature::hazmat::PrehashVerifier;
use rsa::{BigUint, RsaPublicKey};
use sha2::Sha256;

use crate::layout::{reversed, RsaFields, DIGEST_LEN, RSA_LEN, RSA_MODULUS_BITS};
use crate::verify::VerifyOptions;
use crate::Error;

/// PSS salt length used by Secure Boot v2.
pub const SALT_LEN: usize = 32;

/// Precomputed RSA-peripheral parameters of a modulus, in the convention of
/// ESP-IDF `components/mbedtls/port/bignum/esp_bignum.c` @ v6.1.1 (L97–137).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MontgomeryParams {
    /// `R = 2^(2·3072) mod N`, big-endian.
    pub r_be: [u8; RSA_LEN],
    /// `M' = -N^-1 mod 2^32`.
    pub m_prime: u32,
}

impl core::fmt::Debug for MontgomeryParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Public values, but 384 bytes are noise in logs.
        f.debug_struct("MontgomeryParams")
            .field("m_prime", &format_args!("0x{:08x}", self.m_prime))
            .finish_non_exhaustive()
    }
}

/// Bit length of a big-endian unsigned integer.
pub(crate) fn bit_length_be(bytes: &[u8]) -> u32 {
    let mut remaining_bytes = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    for &b in bytes {
        if b != 0 {
            return remaining_bytes
                .saturating_mul(8)
                .saturating_sub(b.leading_zeros());
        }
        remaining_bytes = remaining_bytes.saturating_sub(1);
    }
    0
}

fn check_modulus_bits(modulus_be: &[u8; RSA_LEN]) -> Result<(), Error> {
    let bits = bit_length_be(modulus_be);
    if bits == RSA_MODULUS_BITS {
        Ok(())
    } else {
        Err(Error::RsaModulusSize { bits })
    }
}

/// Verifies an RSA-3072 RSASSA-PSS signature over a SHA-256 digest
/// (MGF1-SHA-256, salt length 32), with all integers **big-endian** (RFC 8017
/// OS2IP/I2OSP). This is the exact function the ESP block path calls after
/// reversing the stored little-endian fields.
///
/// # Errors
///
/// [`Error::RsaModulusSize`] unless the modulus has exactly 3072 bits;
/// [`Error::RsaKeyRejected`] if `rsa` rejects `(N, e)` (even `N`, `e` even or
/// < 3, `e ≥ N`); [`Error::SignatureInvalid`] otherwise on failure (including a
/// signature value ≥ N).
pub fn verify_rsa3072_pss_sha256_prehash(
    modulus_be: &[u8; RSA_LEN],
    exponent: u32,
    digest: &[u8; DIGEST_LEN],
    signature_be: &[u8; RSA_LEN],
) -> Result<(), Error> {
    check_modulus_bits(modulus_be)?;
    let n = BigUint::from_bytes_be(modulus_be);
    let e = BigUint::from_bytes_be(&exponent.to_be_bytes());
    let key = RsaPublicKey::new(n, e).map_err(|_| Error::RsaKeyRejected)?;
    let verifying_key = VerifyingKey::<Sha256>::new_with_salt_len(key, SALT_LEN);
    let signature =
        Signature::try_from(signature_be.as_slice()).map_err(|_| Error::SignatureInvalid)?;
    verifying_key
        .verify_prehash(digest.as_slice(), &signature)
        .map_err(|_| Error::SignatureInvalid)
}

/// Computes `R = 2^6144 mod N` and `M' = -N^-1 mod 2^32` for a 3072-bit
/// big-endian modulus (ESP-IDF `esp_bignum.c` conventions; see
/// [`MontgomeryParams`]). Uses `num-bigint-dig` arithmetic from `rsa`.
///
/// # Errors
///
/// [`Error::RsaModulusSize`] unless the modulus has exactly 3072 bits;
/// [`Error::RsaKeyRejected`] if the modulus is even (no inverse mod 2^32).
pub fn montgomery_params(modulus_be: &[u8; RSA_LEN]) -> Result<MontgomeryParams, Error> {
    check_modulus_bits(modulus_be)?;
    let n0 = modulus_be
        .last_chunk::<4>()
        .map_or(0, |w| u32::from_be_bytes(*w));
    if n0 & 1 == 0 {
        return Err(Error::RsaKeyRejected);
    }
    // Newton iteration for x = n0^-1 mod 2^32: for odd n0, n0·n0 ≡ 1 (mod 8),
    // so x = n0 is correct to 3 bits and each step doubles the correct bits
    // (3 → 6 → 12 → 24 → 48 ≥ 32). Plain integer arithmetic, not a crypto primitive.
    let mut inv = n0;
    for _ in 0..4 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inv)));
    }
    let m_prime = inv.wrapping_neg();

    let n = BigUint::from_bytes_be(modulus_be);
    let r_squared = BigUint::from_bytes_be(&[1u8]) << (2 * RSA_LEN * 8);
    // `n` is non-zero: its top bit is set (checked above).
    let r = &r_squared % &n;
    let r_bytes = r.to_bytes_be();
    let mut r_be = [0u8; RSA_LEN];
    // r < n < 2^3072, so r_bytes.len() <= 384; right-align (big-endian).
    let start = RSA_LEN.saturating_sub(r_bytes.len());
    if let Some(dst) = r_be.get_mut(start..) {
        for (d, s) in dst.iter_mut().zip(r_bytes.iter()) {
            *d = *s;
        }
    }
    Ok(MontgomeryParams { r_be, m_prime })
}

/// Block path: LE fields → policy → BE verification.
pub(crate) fn verify_fields(
    f: &RsaFields<'_>,
    digest: &[u8; DIGEST_LEN],
    opts: &VerifyOptions,
) -> Result<(), Error> {
    let modulus_be = reversed(f.modulus_le);
    check_modulus_bits(&modulus_be)?;
    if let Some(required) = opts.required_rsa_exponent {
        if f.exponent != required {
            return Err(Error::RsaExponentNotAllowed(f.exponent));
        }
    }
    if opts.check_rsa_precomputed {
        let expected = montgomery_params(&modulus_be)?;
        // Public values: plain comparison.
        if expected.m_prime != f.m_prime {
            return Err(Error::RsaMPrimeMismatch);
        }
        if expected.r_be != reversed(f.r_le) {
            return Err(Error::RsaRInverseMismatch);
        }
    }
    let signature_be = reversed(f.signature_le);
    verify_rsa3072_pss_sha256_prehash(&modulus_be, f.exponent, digest, &signature_be)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_length() {
        assert_eq!(bit_length_be(&[]), 0);
        assert_eq!(bit_length_be(&[0, 0]), 0);
        assert_eq!(bit_length_be(&[0, 1]), 1);
        assert_eq!(bit_length_be(&[0x80, 0]), 16);
        assert_eq!(bit_length_be(&[0, 0x7F, 0xFF]), 15);
        assert_eq!(bit_length_be(&[0xC6; 384]), 3072);
    }

    #[test]
    fn short_modulus_rejected_before_rsa() {
        let mut n = [0xFFu8; 384];
        n[0] = 0;
        assert_eq!(
            verify_rsa3072_pss_sha256_prehash(&n, 65_537, &[0; 32], &[0; 384]),
            Err(Error::RsaModulusSize { bits: 3064 })
        );
    }

    #[test]
    fn even_modulus_rejected_by_rsa_crate() {
        let mut n = [0xFFu8; 384];
        n[383] = 0xFE;
        assert_eq!(
            verify_rsa3072_pss_sha256_prehash(&n, 65_537, &[0; 32], &[0; 384]),
            Err(Error::RsaKeyRejected)
        );
        assert_eq!(montgomery_params(&n), Err(Error::RsaKeyRejected));
    }

    #[test]
    fn m_prime_definition() {
        // Any odd 3072-bit value: N·M' ≡ -1 (mod 2^32) by definition.
        let mut n = [0xA7u8; 384];
        n[383] = 0x3B;
        let p = montgomery_params(&n).unwrap();
        let n0 = u32::from_be_bytes([n[380], n[381], n[382], n[383]]);
        assert_eq!(n0.wrapping_mul(p.m_prime), u32::MAX);
    }

    #[test]
    fn r_definition_small_check() {
        // N = 2^3072 - 1 (all 0xFF): 2^6144 = (2^3072)^2 ≡ 1^2 = 1 (mod N).
        let n = [0xFFu8; 384];
        let p = montgomery_params(&n).unwrap();
        let mut one = [0u8; 384];
        one[383] = 1;
        assert_eq!(p.r_be, one);
        // n0 = 0xFFFFFFFF = -1, so -1·M' ≡ -1 → M' = 1.
        assert_eq!(p.m_prime, 1);
    }
}
