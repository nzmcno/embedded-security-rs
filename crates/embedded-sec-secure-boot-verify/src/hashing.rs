//! SHA-256 image and key digests (RustCrypto `sha2`) and constant-time
//! comparison (`subtle`).

use core::fmt;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::layout::{self, Fields, BLOCK_LEN, DIGEST_LEN};
use crate::verify::{verify_prehashed, VerifyOptions, Verified};
use crate::Error;

/// Length of an ESP32-C2 eFuse key digest (first half of the SHA-256,
/// `ESP_SECURE_BOOT_KEY_DIGEST_LEN = 32 / 2` in ESP-IDF `esp_secure_boot.h`).
pub const EFUSE_DIGEST_LEN_C2: usize = 16;

/// Constant-time equality of two byte strings (different lengths compare unequal).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// SHA-256 over `data`.
pub(crate) fn sha256(data: &[u8]) -> [u8; DIGEST_LEN] {
    Sha256::digest(data).into()
}

/// SHA-256 of the image content, as ESP-IDF computes it before verification.
///
/// `image` must be every byte that precedes the signature sector (the image
/// padded to a 4096-byte multiple), not including the sector itself.
#[must_use]
pub fn image_digest(image: &[u8]) -> [u8; DIGEST_LEN] {
    sha256(image)
}

/// SHA-256 of the block's public-key material: the value ESP-IDF compares with
/// the key digests in eFuse.
///
/// RSA: bytes 36..812 (`N`, `e`, `R`, `M'`, 776 bytes). ECDSA: bytes 36..101
/// (curve id, X, Y; 65 bytes — `sizeof(ecdsa.key)` of the packed ROM struct).
/// The block must pass the magic, CRC and version checks first, as in ESP-IDF.
///
/// # Errors
///
/// [`Error::BadMagic`], [`Error::CrcMismatch`] or [`Error::UnsupportedVersion`].
pub fn key_digest(sig_block: &[u8; BLOCK_LEN]) -> Result<[u8; DIGEST_LEN], Error> {
    Ok(match layout::parse(sig_block)? {
        Fields::Rsa(f) => sha256(f.key_material),
        Fields::Ecdsa(f) => sha256(f.key_material),
    })
}

/// Checks, in constant time, that the block's key digest equals a digest read
/// from eFuse by the caller.
///
/// `efuse_digest` is 32 bytes, or 16 bytes for ESP32-C2, which stores only the
/// first half of the SHA-256 (in that case the first 16 bytes are compared).
/// This only establishes *which key* signed; combine it with
/// [`crate::verify_image`] to establish that the image is signed by that key.
///
/// # Errors
///
/// [`Error::InvalidEfuseDigestLength`], the structural errors of
/// [`key_digest`], or [`Error::KeyDigestMismatch`].
pub fn verify_against_efuse_digest(
    sig_block: &[u8; BLOCK_LEN],
    efuse_digest: &[u8],
) -> Result<(), Error> {
    let compare_len = match efuse_digest.len() {
        DIGEST_LEN => DIGEST_LEN,
        EFUSE_DIGEST_LEN_C2 => EFUSE_DIGEST_LEN_C2,
        other => return Err(Error::InvalidEfuseDigestLength(other)),
    };
    let digest = key_digest(sig_block)?;
    let prefix = digest.get(..compare_len).unwrap_or(&[]);
    if ct_eq(prefix, efuse_digest) {
        Ok(())
    } else {
        Err(Error::KeyDigestMismatch)
    }
}

/// Fails with [`Error::ImageNotSectorAligned`] if the policy requires a
/// 4096-byte multiple and `len` is not one.
pub(crate) fn check_alignment(len: u64, opts: &VerifyOptions) -> Result<(), Error> {
    // SECTOR_ALIGN (4096) always fits in u64.
    let align = layout::SECTOR_ALIGN as u64;
    if opts.require_sector_aligned_image && len % align != 0 {
        return Err(Error::ImageNotSectorAligned { len });
    }
    Ok(())
}

/// Streaming SHA-256 over image content supplied in chunks (e.g. read from
/// flash sector by sector), followed by block verification.
///
/// ```rust,ignore
/// let mut hasher = ImageHasher::new();
/// for chunk in image.chunks(4096) {
///     hasher.update(chunk);
/// }
/// let verified = hasher.verify(&sig_block, &VerifyOptions::default())?;
/// ```
#[derive(Clone, Default)]
pub struct ImageHasher {
    sha: Sha256,
    len: u64,
}

impl ImageHasher {
    /// Creates an empty hasher.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds the next chunk of image content.
    pub fn update(&mut self, chunk: &[u8]) {
        self.sha.update(chunk);
        let added = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        self.len = self.len.saturating_add(added);
    }

    /// Number of bytes fed so far (saturating).
    #[must_use]
    pub fn bytes_hashed(&self) -> u64 {
        self.len
    }

    /// Returns the SHA-256 of everything fed so far.
    #[must_use]
    pub fn finalize(self) -> [u8; DIGEST_LEN] {
        self.sha.finalize().into()
    }

    /// Finishes hashing and verifies `sig_block` against the digest, applying
    /// the alignment policy to [`ImageHasher::bytes_hashed`].
    ///
    /// # Errors
    ///
    /// As [`crate::verify_image`].
    pub fn verify(
        self,
        sig_block: &[u8; BLOCK_LEN],
        opts: &VerifyOptions,
    ) -> Result<Verified, Error> {
        check_alignment(self.len, opts)?;
        let digest = self.finalize();
        verify_prehashed(&digest, sig_block, opts)
    }
}

impl fmt::Debug for ImageHasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageHasher")
            .field("bytes_hashed", &self.len)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_answer() {
        // FIPS 180-2 Appendix B.1: SHA-256("abc").
        let expected = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(image_digest(b"abc"), expected);
    }

    #[test]
    fn streaming_equals_one_shot() {
        let data: std::vec::Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let mut h = ImageHasher::new();
        for chunk in data.chunks(333) {
            h.update(chunk);
        }
        assert_eq!(h.bytes_hashed(), 10_000);
        assert_eq!(h.finalize(), image_digest(&data));
    }

    #[test]
    fn ct_eq_semantics() {
        assert!(ct_eq(&[1, 2, 3], &[1, 2, 3]));
        assert!(!ct_eq(&[1, 2, 3], &[1, 2, 4]));
        assert!(!ct_eq(&[1, 2], &[1, 2, 3]));
    }

    #[test]
    fn alignment_policy() {
        let strict = VerifyOptions::default();
        assert!(check_alignment(0, &strict).is_ok());
        assert!(check_alignment(4096, &strict).is_ok());
        assert_eq!(
            check_alignment(4095, &strict),
            Err(Error::ImageNotSectorAligned { len: 4095 })
        );
        assert_eq!(
            check_alignment(4097, &strict),
            Err(Error::ImageNotSectorAligned { len: 4097 })
        );
        let mut relaxed = VerifyOptions::default();
        relaxed.require_sector_aligned_image = false;
        assert!(check_alignment(4095, &relaxed).is_ok());
    }

    #[test]
    fn debug_does_not_dump_state() {
        let s = std::format!("{:?}", ImageHasher::new());
        assert_eq!(s, "ImageHasher { bytes_hashed: 0, .. }");
    }
}
