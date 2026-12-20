//! `embedded-sec-secure-boot-verify`: offline cryptographic verification of
//! ESP Secure Boot v2 signature blocks with established RustCrypto crates.
//!
//! Given the image content (everything before the 4 KiB-aligned signature
//! sector) and a 1216-byte signature block, it checks magic, CRC and version,
//! compares the stored image digest with SHA-256 of the image in constant time,
//! and verifies the signature:
//!
//! - **RSA-3072 RSASSA-PSS** (version `0x02`; ESP32-S3 and most chips) with
//!   SHA-256, MGF1-SHA-256 and a 32-byte salt via `rsa` 0.9 (feature `rsa`,
//!   default; needs `alloc`);
//! - **ECDSA P-256** (version `0x03`, curve id 2; ESP32-C6/-H2, not ESP32-S3)
//!   via `p256` 0.13 (feature `ecdsa`, heap-free).
//!
//! A [`Verified`] result means "signed by the key **in the block**". Trust needs
//! one more step: the block's key digest ([`key_digest`]) must match a digest
//! burned into eFuse ([`verify_against_efuse_digest`]) or be in a caller list
//! ([`verify_sector_prehashed`]).
//!
//! ```rust,ignore
//! use embedded_sec_secure_boot_verify::{verify_image, verify_against_efuse_digest, VerifyOptions};
//!
//! let verified = verify_image(image, &sig_block, &VerifyOptions::default())?;
//! verify_against_efuse_digest(&sig_block, &efuse_key_digest)?;
//! ```
//!
//! Format facts come from Espressif's Apache-2.0 ESP-IDF sources and docs
//! (tag v6.1.1; see `docs/design.md`). Nothing was taken from GPL tooling. No
//! cryptographic primitive is implemented here; the only in-house algorithm is
//! the non-cryptographic CRC-32 integrity check.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod assemble;
mod crc;
#[cfg(feature = "ecdsa")]
pub mod ecdsa_p256;
mod error;
mod hashing;
pub mod layout;
#[cfg(feature = "rsa")]
pub mod rsa_pss;
mod verify;

pub use crc::crc32_iso_hdlc;
pub use error::Error;
pub use hashing::{
    image_digest, key_digest, verify_against_efuse_digest, ImageHasher, EFUSE_DIGEST_LEN_C2,
};
pub use layout::{Scheme, BLOCK_LEN, DIGEST_LEN, SECTOR_ALIGN, SIGNATURE_AREA_LEN};
pub use verify::{
    verify_image, verify_prehashed, verify_sector_prehashed, SectorVerified, Verified,
    VerifyOptions,
};
