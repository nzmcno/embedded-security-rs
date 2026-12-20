//! ECDSA P-256 / SHA-256 verification of Secure Boot v2 ECDSA blocks via the
//! RustCrypto `p256` crate 0.13.2 (`ecdsa` 0.16).
//!
//! Applies to chips whose ROM implements ECDSA Secure Boot v2 (ESP32-C6, -H2,
//! ... — **not** ESP32-S3). Layout and byte order: ESP-IDF
//! `esp32c6/rom/secure_boot.h` L89–107 and `secure_boot_ecdsa_signature.c`
//! L74–79, L95–105 @ v6.1.1 (X, Y, r, s stored little-endian; verification is
//! `PSA_ALG_ECDSA(PSA_ALG_SHA_256)` over the 32-byte image digest).
//!
//! The image digest is passed as the ECDSA prehash through
//! `signature::hazmat::PrehashVerifier`. Standard ECDSA semantics apply: both
//! low-S and high-S signatures verify (PSA does not require low-S either).
//! P-192 (curve id 1) and P-384 blocks are out of scope.

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};

use crate::layout::{reversed, EcdsaFields, DIGEST_LEN, P256_SCALAR_LEN};
use crate::Error;

const SEC1_UNCOMPRESSED_TAG: u8 = 0x04;

/// Verifies an ECDSA P-256 signature over a SHA-256 digest with all values
/// **big-endian** (SEC 1 / IEEE P1363). This is the exact function the ESP
/// block path calls after reversing the stored little-endian fields.
///
/// # Errors
///
/// [`Error::EcdsaKeyRejected`] if `(x, y)` is not a valid P-256 point;
/// [`Error::SignatureInvalid`] if `r` or `s` is zero or not below the group
/// order, or the signature does not verify.
pub fn verify_p256_sha256_prehash(
    x_be: &[u8; P256_SCALAR_LEN],
    y_be: &[u8; P256_SCALAR_LEN],
    digest: &[u8; DIGEST_LEN],
    r_be: &[u8; P256_SCALAR_LEN],
    s_be: &[u8; P256_SCALAR_LEN],
) -> Result<(), Error> {
    let mut sec1 = [0u8; 1 + 2 * P256_SCALAR_LEN];
    {
        let (tag, coords) = sec1.split_at_mut(1);
        tag.fill(SEC1_UNCOMPRESSED_TAG);
        let (x, y) = coords.split_at_mut(P256_SCALAR_LEN);
        x.copy_from_slice(x_be);
        y.copy_from_slice(y_be);
    }
    let mut rs = [0u8; 2 * P256_SCALAR_LEN];
    {
        let (r, s) = rs.split_at_mut(P256_SCALAR_LEN);
        r.copy_from_slice(r_be);
        s.copy_from_slice(s_be);
    }
    let key = VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| Error::EcdsaKeyRejected)?;
    let signature = Signature::from_slice(&rs).map_err(|_| Error::SignatureInvalid)?;
    key.verify_prehash(digest.as_slice(), &signature)
        .map_err(|_| Error::SignatureInvalid)
}

/// Block path: LE fields → BE verification. The curve id was checked by the caller.
pub(crate) fn verify_fields(f: &EcdsaFields<'_>, digest: &[u8; DIGEST_LEN]) -> Result<(), Error> {
    verify_p256_sha256_prehash(
        &reversed(f.x_le),
        &reversed(f.y_le),
        digest,
        &reversed(f.r_le),
        &reversed(f.s_le),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn point_not_on_curve_is_rejected() {
        // (0, 0) is not on P-256 (b != 0).
        assert_eq!(
            verify_p256_sha256_prehash(&[0; 32], &[0; 32], &[0; 32], &[1; 32], &[1; 32]),
            Err(Error::EcdsaKeyRejected)
        );
    }
}
