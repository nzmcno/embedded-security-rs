//! Verification entry points: policy, check order and dispatch to the
//! RustCrypto-backed scheme modules.

use subtle::{Choice, ConstantTimeEq};

use crate::hashing::{check_alignment, ct_eq, image_digest, sha256};
use crate::layout::{
    self, EcdsaFields, Fields, RsaFields, Scheme, BLOCK_LEN, CURVE_ID_P256, DIGEST_LEN,
    MAX_BLOCKS, SIGNATURE_AREA_LEN,
};
use crate::Error;

/// Caller policy for verification.
///
/// `#[non_exhaustive]`: start from [`VerifyOptions::default`] and assign fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct VerifyOptions {
    /// Reject an image whose length is not a multiple of 4096 bytes
    /// (default `true`). ESP-IDF hashes `ALIGN_UP(length, 4096)` bytes and finds
    /// the signature sector right after them, so an unaligned input is almost
    /// certainly not the hashed content. Disable only for raw known-answer tests.
    pub require_sector_aligned_image: bool,
    /// Accept only this RSA public exponent (default `Some(65_537)`), or any
    /// exponent the `rsa` crate accepts (odd, 3 ≤ e < N) when `None`.
    /// This is a policy choice, not a format rule.
    pub required_rsa_exponent: Option<u32>,
    /// Also check the precomputed `M'` and `R` fields against the modulus
    /// (default `false`). The ROM uses them for the RSA peripheral, so an
    /// inconsistent pair would fail on the chip even if the PSS signature is
    /// valid. The definitions (`M' = -N^-1 mod 2^32`, `R = 2^6144 mod N`, stored
    /// little-endian) come from ESP-IDF's `esp_bignum.c` and are **unconfirmed**
    /// against an `espsecure`-signed image; see `docs/design.md`.
    pub check_rsa_precomputed: bool,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            require_sector_aligned_image: true,
            required_rsa_exponent: Some(65_537),
            check_rsa_precomputed: false,
        }
    }
}

/// Successful verification result.
///
/// Means: the block is well-formed, its image digest equals the computed one,
/// and its signature verifies **with the public key contained in the block**.
/// It does not mean the key is trusted — compare [`Verified::key_digest`] with
/// the eFuse digests (or use [`verify_sector_prehashed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Verified {
    /// Signature scheme of the block.
    pub scheme: Scheme,
    /// SHA-256 image digest that was verified.
    pub image_digest: [u8; DIGEST_LEN],
    /// SHA-256 digest of the block's public-key material (eFuse format).
    pub key_digest: [u8; DIGEST_LEN],
}

/// Result of [`verify_sector_prehashed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SectorVerified {
    /// Index (0..3) of the block that verified.
    pub slot: usize,
    /// Verification details of that block.
    pub verified: Verified,
}

/// Hashes `image` with SHA-256 and verifies `sig_block` against the digest.
///
/// `image` is every byte before the signature sector (the content padded to a
/// multiple of 4096 bytes). Structural block errors are reported before the
/// image is hashed.
///
/// # Errors
///
/// [`Error::ImageNotSectorAligned`] (policy), then everything
/// [`verify_prehashed`] returns.
pub fn verify_image(
    image: &[u8],
    sig_block: &[u8; BLOCK_LEN],
    opts: &VerifyOptions,
) -> Result<Verified, Error> {
    check_alignment(u64::try_from(image.len()).unwrap_or(u64::MAX), opts)?;
    // Fail fast on a corrupt block before hashing a possibly large image.
    layout::parse(sig_block)?;
    let digest = image_digest(image);
    verify_prehashed(&digest, sig_block, opts)
}

/// Verifies `sig_block` against an image digest the caller already computed.
///
/// Check order: magic → CRC → version → (ECDSA) curve id → scheme feature
/// enabled → constant-time image-digest comparison → scheme-specific key
/// checks → signature verification (PSS mHash / ECDSA `z` = image digest).
///
/// # Errors
///
/// [`Error::BadMagic`], [`Error::CrcMismatch`], [`Error::UnsupportedVersion`],
/// [`Error::UnsupportedCurve`], [`Error::SchemeNotEnabled`],
/// [`Error::ImageDigestMismatch`], [`Error::RsaModulusSize`],
/// [`Error::RsaExponentNotAllowed`], [`Error::RsaMPrimeMismatch`],
/// [`Error::RsaRInverseMismatch`], [`Error::RsaKeyRejected`],
/// [`Error::EcdsaKeyRejected`] or [`Error::SignatureInvalid`].
pub fn verify_prehashed(
    image_digest: &[u8; DIGEST_LEN],
    sig_block: &[u8; BLOCK_LEN],
    opts: &VerifyOptions,
) -> Result<Verified, Error> {
    match layout::parse(sig_block)? {
        Fields::Rsa(f) => {
            if !cfg!(feature = "rsa") {
                return Err(Error::SchemeNotEnabled(Scheme::Rsa3072Pss));
            }
            check_image_digest(f.image_digest, image_digest)?;
            verify_rsa(&f, image_digest, opts)?;
            Ok(Verified {
                scheme: Scheme::Rsa3072Pss,
                image_digest: *image_digest,
                key_digest: sha256(f.key_material),
            })
        }
        Fields::Ecdsa(f) => {
            if f.curve_id != CURVE_ID_P256 {
                return Err(Error::UnsupportedCurve(f.curve_id));
            }
            if !cfg!(feature = "ecdsa") {
                return Err(Error::SchemeNotEnabled(Scheme::EcdsaP256));
            }
            check_image_digest(f.image_digest, image_digest)?;
            verify_ecdsa(&f, image_digest)?;
            Ok(Verified {
                scheme: Scheme::EcdsaP256,
                image_digest: *image_digest,
                key_digest: sha256(f.key_material),
            })
        }
    }
}

/// Verifies a signature sector the way ESP-IDF's application-side verifier
/// does: each of the three blocks that is structurally valid **and** whose key
/// digest is in `trusted_key_digests` is verified; the first success wins.
///
/// `sector` starts at the signature sector (at least 3648 bytes; the trailing
/// padding up to 4096 is not inspected). Untrusted or malformed slots are
/// skipped, as in ESP-IDF (`secure_boot_signatures_app.c` L240–284 @ v6.1.1).
///
/// # Errors
///
/// [`Error::Truncated`] if `sector` is shorter than 3648 bytes; the error of
/// the last trusted slot that failed verification; otherwise
/// [`Error::NoTrustedBlock`].
pub fn verify_sector_prehashed(
    image_digest: &[u8; DIGEST_LEN],
    sector: &[u8],
    trusted_key_digests: &[[u8; DIGEST_LEN]],
    opts: &VerifyOptions,
) -> Result<SectorVerified, Error> {
    let area = sector
        .first_chunk::<SIGNATURE_AREA_LEN>()
        .ok_or(Error::Truncated {
            needed: SIGNATURE_AREA_LEN,
            available: sector.len(),
        })?;
    let mut last_error: Option<Error> = None;
    for (slot, chunk) in area.chunks_exact(BLOCK_LEN).take(MAX_BLOCKS).enumerate() {
        let Ok(block) = <&[u8; BLOCK_LEN]>::try_from(chunk) else {
            continue;
        };
        let Ok(key) = crate::key_digest(block) else {
            continue; // structurally invalid or erased slot
        };
        let trusted = trusted_key_digests
            .iter()
            .fold(Choice::from(0u8), |acc, t| acc | t.as_slice().ct_eq(key.as_slice()));
        if !bool::from(trusted) {
            continue;
        }
        match verify_prehashed(image_digest, block, opts) {
            Ok(verified) => return Ok(SectorVerified { slot, verified }),
            Err(e) => last_error = Some(e),
        }
    }
    Err(last_error.unwrap_or(Error::NoTrustedBlock))
}

fn check_image_digest(stored: &[u8; DIGEST_LEN], computed: &[u8; DIGEST_LEN]) -> Result<(), Error> {
    if ct_eq(stored, computed) {
        Ok(())
    } else {
        Err(Error::ImageDigestMismatch)
    }
}

#[cfg(feature = "rsa")]
fn verify_rsa(
    f: &RsaFields<'_>,
    digest: &[u8; DIGEST_LEN],
    opts: &VerifyOptions,
) -> Result<(), Error> {
    crate::rsa_pss::verify_fields(f, digest, opts)
}

#[cfg(not(feature = "rsa"))]
fn verify_rsa(
    _f: &RsaFields<'_>,
    _digest: &[u8; DIGEST_LEN],
    _opts: &VerifyOptions,
) -> Result<(), Error> {
    Err(Error::SchemeNotEnabled(Scheme::Rsa3072Pss))
}

#[cfg(feature = "ecdsa")]
fn verify_ecdsa(f: &EcdsaFields<'_>, digest: &[u8; DIGEST_LEN]) -> Result<(), Error> {
    crate::ecdsa_p256::verify_fields(f, digest)
}

#[cfg(not(feature = "ecdsa"))]
fn verify_ecdsa(_f: &EcdsaFields<'_>, _digest: &[u8; DIGEST_LEN]) -> Result<(), Error> {
    Err(Error::SchemeNotEnabled(Scheme::EcdsaP256))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assemble::{assemble_rsa_block, RsaBlockParts};

    fn rsa_block_with_digest(digest: &[u8; 32], modulus_be: &[u8; 384]) -> [u8; BLOCK_LEN] {
        assemble_rsa_block(&RsaBlockParts {
            image_digest: digest,
            modulus_be,
            exponent: 65_537,
            r_be: &[0u8; 384],
            m_prime: 0,
            signature_be: &[0x5Au8; 384],
        })
    }

    #[test]
    fn default_options() {
        let o = VerifyOptions::default();
        assert!(o.require_sector_aligned_image);
        assert_eq!(o.required_rsa_exponent, Some(65_537));
        assert!(!o.check_rsa_precomputed);
    }

    #[test]
    fn digest_mismatch_reported_before_any_key_check() {
        // Modulus is all zero (would be RsaModulusSize), but the digest check runs first.
        let block = rsa_block_with_digest(&[1u8; 32], &[0u8; 384]);
        assert_eq!(
            verify_prehashed(&[2u8; 32], &block, &VerifyOptions::default()),
            if cfg!(feature = "rsa") {
                Err(Error::ImageDigestMismatch)
            } else {
                Err(Error::SchemeNotEnabled(Scheme::Rsa3072Pss))
            }
        );
    }

    #[cfg(feature = "rsa")]
    #[test]
    fn modulus_top_bit_clear_is_rejected() {
        let mut modulus_be = [0xFFu8; 384];
        modulus_be[0] = 0x7F; // 3071 bits
        let block = rsa_block_with_digest(&[1u8; 32], &modulus_be);
        assert_eq!(
            verify_prehashed(&[1u8; 32], &block, &VerifyOptions::default()),
            Err(Error::RsaModulusSize { bits: 3071 })
        );
    }

    #[test]
    fn sector_too_short() {
        let sector = [0xFFu8; SIGNATURE_AREA_LEN - 1];
        assert_eq!(
            verify_sector_prehashed(&[0u8; 32], &sector, &[[0u8; 32]], &VerifyOptions::default()),
            Err(Error::Truncated { needed: SIGNATURE_AREA_LEN, available: SIGNATURE_AREA_LEN - 1 })
        );
    }

    #[test]
    fn erased_sector_has_no_trusted_block() {
        let sector = [0xFFu8; 4096];
        assert_eq!(
            verify_sector_prehashed(&[0u8; 32], &sector, &[[0u8; 32]], &VerifyOptions::default()),
            Err(Error::NoTrustedBlock)
        );
    }

    #[test]
    fn untrusted_valid_block_is_skipped() {
        let block = rsa_block_with_digest(&[1u8; 32], &[0u8; 384]);
        let mut sector = [0xFFu8; 4096];
        sector[..BLOCK_LEN].copy_from_slice(&block);
        // Trusted list does not contain this block's key digest.
        assert_eq!(
            verify_sector_prehashed(&[1u8; 32], &sector, &[[0u8; 32]], &VerifyOptions::default()),
            Err(Error::NoTrustedBlock)
        );
        // Empty trusted list: nothing is trusted.
        assert_eq!(
            verify_sector_prehashed(&[1u8; 32], &sector, &[], &VerifyOptions::default()),
            Err(Error::NoTrustedBlock)
        );
    }

    #[test]
    fn trusted_but_failing_block_reports_its_error() {
        let block = rsa_block_with_digest(&[1u8; 32], &[0u8; 384]);
        let trusted = crate::key_digest(&block).unwrap();
        let mut sector = [0xFFu8; 4096];
        sector[BLOCK_LEN..2 * BLOCK_LEN].copy_from_slice(&block);
        let r = verify_sector_prehashed(&[9u8; 32], &sector, &[trusted], &VerifyOptions::default());
        if cfg!(feature = "rsa") {
            assert_eq!(r, Err(Error::ImageDigestMismatch));
        } else {
            assert_eq!(r, Err(Error::SchemeNotEnabled(Scheme::Rsa3072Pss)));
        }
    }
}
