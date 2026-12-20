//! `embedded-sec-efuse-posture`: interprets **supplied** ESP32-S3 eFuse
//! BLOCK0 words (the system/security parameter block) into a typed security
//! posture with severity-ranked findings that cite their sources.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # What it does
//!
//! - [`Block0`]: the six BLOCK0 read-register words in the order
//!   `EFUSE_RD_WR_DIS_REG`, `EFUSE_RD_REPEAT_DATA0_REG` ..
//!   `EFUSE_RD_REPEAT_DATA4_REG` (ESP32-S3 TRM v1.8 §5.3.3), or their 24-byte
//!   little-endian form.
//! - [`ESP32S3_BLOCK0_FIELDS`]: a table-driven field map, every row cited to
//!   ESP-IDF v6.1.1 `components/efuse/esp32s3/esp_efuse_table.csv`.
//! - [`decode`] → [`Posture`]: flash encryption (disabled / development /
//!   release), Secure Boot v2 (digest slots, revocation, aggressive revoke),
//!   pad and USB JTAG (enabled / soft / hard), ROM download mode (enabled /
//!   secure / disabled), anti-rollback secure version, and per-key-block
//!   purpose and read/write protection.
//! - [`assess`](fn@assess) → [`Findings`]: 21 rules with stable codes `EFP-001` ..
//!   `EFP-021` (see [`FindingCode`]).
//! - `Display` on [`Posture`], [`Finding`], [`Findings`] and [`Report`].
//!
//! # What it does not do
//!
//! It does not read or program eFuses, holds no `unsafe`, never sees key
//! material, and contains no guidance on bypassing or attacking eFuse
//! protections: findings describe the observed configuration and its risk.
//! Only ESP32-S3 is implemented; other [`Chip`] values return
//! [`Error::UnsupportedChip`].
//!
//! # Example
//!
//! ```rust
//! use embedded_sec_efuse_posture::{decode, Block0, Chip, FindingCode, FlashEncryption};
//!
//! // Factory-fresh chip: no eFuse burned.
//! let posture = decode(Chip::Esp32S3, &Block0::ZERO).unwrap();
//! assert_eq!(posture.flash_encryption(), FlashEncryption::Disabled);
//! let findings = posture.findings();
//! assert!(findings.contains(FindingCode::FlashEncryptionDisabled));
//! assert!(findings.contains(FindingCode::DownloadModeUnrestricted));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod assess;
mod block0;
mod chip;
mod error;
mod finding;
mod posture;
mod purpose;
mod report;
mod table;

pub use assess::assess;
pub use block0::{Block0, BLOCK0_BYTES, BLOCK0_WORDS};
pub use chip::Chip;
pub use error::Error;
pub use finding::{Finding, FindingCode, Findings, Severity, Subject, MAX_FINDINGS};
pub use posture::{
    decode, decode_le_bytes, DownloadMode, FlashEncryption, JtagState, KeyBlock, Posture,
};
pub use purpose::KeyPurpose;
pub use report::Report;
pub use table::{
    Field, FieldDef, WrDisBit, DIGEST_SLOTS, ESP32S3_BLOCK0_FIELDS, FIRST_KEY_EFUSE_BLOCK,
    KEY_BLOCKS, RD_DIS_BLOCK_SYS_DATA2,
};
