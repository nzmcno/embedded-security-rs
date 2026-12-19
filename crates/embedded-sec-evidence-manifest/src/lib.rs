//! `embedded-sec-evidence-manifest`: bounded evidence manifest model with
//! canonical JSON and `sha256sum`-format serialization.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! - [`Manifest`]: case id, creator tool, creation time ([`Rfc3339`], caller
//!   supplied) and up to `N` [`Entry`] records (artifact id, kind, size,
//!   caller-computed SHA-256, optional source, acquisition time,
//!   sensitivity). No heap; strings are borrowed and validated.
//! - Canonical JSON (RFC 8785 subset) via any `core::fmt::Write`
//!   ([`Manifest::write_canonical_json`], [`Manifest::to_canonical_json`]).
//! - `sha256sum` text lines: writer ([`Manifest::write_sha256sum`]) and
//!   strict parser ([`parse_sha256sum`]).
//! - Constant-time digest verification with `subtle`
//!   ([`Entry::verify`], [`Manifest::verify`], [`ChecksumLine::verify`]).
//! - Feature `sha2`: [`Manifest::self_digest`], SHA-256 of the canonical JSON.
//!
//! This crate never hashes artifacts and never reads a clock.
//!
//! ```rust
//! use embedded_sec_evidence_manifest::{ArtifactKind, Entry, Manifest};
//!
//! let mut m = Manifest::<4>::new("CASE-2026-001", "demo/0.1", 1_798_761_600).unwrap();
//! m.push(Entry::new("fw/app.bin", ArtifactKind::FirmwareImage, 16, [0x11; 32]).unwrap())
//!     .unwrap();
//! let mut buf = [0u8; 512];
//! let n = m.to_canonical_json(&mut buf).unwrap();
//! assert!(buf[..n].starts_with(b"{\"case_id\":\"CASE-2026-001\""));
//! assert!(m.verify("fw/app.bin", 16, &[0x11; 32]).unwrap().is_match());
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod error;
mod json;
mod model;
#[cfg(feature = "sha2")]
mod self_digest;
mod sumfile;
mod text;
mod time;
mod writer;

pub use error::{Error, ParseError, ParseErrorKind};
pub use json::{FORMAT_NAME, FORMAT_VERSION};
pub use model::{
    digests_equal, ArtifactKind, Entry, Manifest, Sensitivity, Verification, MAX_JSON_INTEGER,
    SHA256_LEN,
};
pub use sumfile::{parse_sha256_hex, parse_sha256sum, ChecksumLine, ChecksumLines, MAX_LINE_LEN};
pub use text::{
    is_valid_artifact_id, is_valid_identifier, is_valid_source, MAX_ARTIFACT_ID_LEN, MAX_ID_LEN,
    MAX_SOURCE_LEN,
};
pub use time::{DateTime, Rfc3339, MAX_UNIX_SECONDS};
pub use writer::SliceWriter;
