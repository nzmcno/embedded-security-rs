//! `embedded-sec-firmware-metadata`: read-only parsing of ESP-IDF application image
//! metadata from supplied bytes, plus policy checks that produce typed findings.
//!
//! It decodes the 24-byte image header (chip id, flash settings, chip revision range),
//! walks at most 16 segment headers with bounds checks, recomputes the one-byte image
//! checksum, locates the optional appended SHA-256 "simple hash", and decodes the
//! `esp_app_desc_t` application descriptor (version, project name, IDF version,
//! anti-rollback `secure_version`). [`assess()`] turns the parsed view into
//! [`Finding`]s against a caller [`ImagePolicy`].
//!
//! Intended for authorized, defensive analysis and on-device self-checks. It does not
//! verify signatures: a matching checksum or simple hash shows consistency, not
//! authenticity.
//!
//! ```rust,ignore
//! use embedded_sec_firmware_metadata::{assess, parse_image, FindingList, ImagePolicy};
//!
//! let image = parse_image(bytes)?;
//! let mut findings = FindingList::<16>::new();
//! let policy = ImagePolicy::esp32s3().with_min_secure_version(2);
//! assess(&image, &policy, image.unchecked_hash_status(), |f| {
//!     findings.push(f);
//! });
//! ```
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod app_desc;
mod assess;
mod error;
mod finding;
mod header;
mod image;
mod region;

pub use app_desc::{
    AppDescError, AppDescriptor, TextError, TextField, TextFieldId, APP_DESC_LEN, APP_DESC_MAGIC,
};
pub use assess::{assess, ImagePolicy};
pub use error::Error;
pub use finding::{Finding, FindingList, Severity};
pub use header::{
    ChipId, ChipRevision, FlashSize, ImageHeader, SpiMode, SpiSpeed, HEADER_LEN, IMAGE_MAGIC,
    MAX_SEGMENTS,
};
pub use image::{
    parse_image, ChecksumCheck, HashStatus, ImageInfo, SegmentInfo, APPENDED_HASH_LEN,
    CHECKSUM_SEED, SEGMENT_HEADER_LEN,
};
pub use region::{
    LoadRegion, RegionKind, ESP32S3_LOAD_REGIONS, MMU_PAGE_SIZE, NON_LOADED_ADDR_LIMIT,
};
