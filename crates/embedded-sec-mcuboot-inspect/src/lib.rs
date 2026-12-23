//! Inspector for **supplied** MCUboot images and image slots.
//!
//! MCUboot is a bootloader for microcontrollers, used by Zephyr and available for ESP32 chips.
//! This crate reads a signed image file or the dump of a slot and describes header, TLV records and
//! slot trailer. It reports what weakens the update protection: an image with a hash but no
//! signature, a security counter that the signature does not cover, records that the bootloader
//! ignores or refuses, or an image that will be reverted at the next boot.
//!
//! **It does not verify signatures or hashes.** [`Signing::SignaturePresent`] means that a signature
//! record exists, not that it is valid. Use `imgtool verify` with the public key for that.
//!
//! **Experimental source.** Code and tests authored but not compiled or executed. ESP32
//! compatibility is a design target, not a verified claim. Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_mcuboot_inspect::{inspect, Context, InputKind, Signing};
//!
//! let context = Context::new().with_input(InputKind::Image);
//! let report = inspect(image_file, &context)?;
//! if report.signing != Signing::SignaturePresent {
//!     println!("do not release this image");
//! }
//! for finding in &report.findings {
//!     println!("[{:?}] {finding}", finding.severity());
//! }
//! ```
//!
//! # Sources
//!
//! Layouts and behaviour follow MCUboot v2.5.0. `docs/design.md` lists the places.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod bytes;
mod context;
mod error;
mod finding;
mod header;
mod inspect;
mod summary;
mod tlv;
mod trailer;
mod view;
mod walk;

pub use context::{Context, InputKind, MaxAlign, SlotRole, UpdateMode};
pub use error::Error;
pub use finding::{Finding, FindingIter, FindingList, Severity, TrailerFlag, MAX_FINDINGS};
pub use header::{Content, Flags, Header, Version, HEADER_LEN};
pub use inspect::{inspect, Report};
pub use summary::{Signing, TlvSummary};
pub use tlv::{EncryptionKind, HashKind, SignatureKind, Tlv, TlvArea, TlvKind, TlvValue};
pub use trailer::{
    Flag, NextBoot, SwapType, Trailer, TrailerFields, TrailerMagic, TrailerNotChecked,
    TrailerStatus,
};
pub use walk::{tlvs, Tlvs};
