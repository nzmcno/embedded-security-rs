//! `embedded-sec-secure-boot-block`: read-only, heap-free parser for the
//! ESP32-S3 RSA Secure Boot v2 signature block and signature sector.
//!
//! It answers inventory questions about a supplied image or authorised flash
//! dump — which of the three slots hold well-formed blocks, which image
//! digest and public key each block claims, whether reserved/padding bytes
//! are clean — **without verifying any signature**. A
//! [`SignatureBlock`] only means "magic, version and CRC are correct";
//! anyone can forge that. Signature verification belongs to the chip ROM or
//! to an established verification crate (see the README).
//!
//! Layout source: ESP-IDF Secure Boot v2 guide ("Signature Block Format") and
//! the Apache-2.0 ESP-IDF headers `esp32s3/rom/secure_boot.h` and
//! `esp32s3/rom/rsa_pss.h`. Nothing is copied from GPL tooling.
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

pub mod block;
mod crc;
mod error;
pub mod sector;

pub use block::{
    SignatureBlock, BLOCK_LEN, CRC_COVERED_LEN, DIGEST_LEN, KEY_MATERIAL_LEN, MAGIC, RSA_LEN,
    VERSION_RSA,
};
pub use crc::crc32_iso_hdlc;
pub use error::Error;
pub use sector::{SignatureSector, Slot, MAX_BLOCKS, SECTOR_LEN, SIGNATURE_AREA_LEN};
