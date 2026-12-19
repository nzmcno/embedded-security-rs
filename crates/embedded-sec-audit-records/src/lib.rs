//! `embedded-sec-audit-records`: bounded, structured audit event records for
//! authorized assessment devices.
//!
//! - [`Record`]: fixed-size event (sequence number, caller timestamp,
//!   [`EventKind`], [`Outcome`], optional actor/subject [`Ident`]s, up to
//!   [`MAX_FIELDS`] key/value [`Field`]s with [`Sensitivity`] flags).
//! - [`RecordLog`]: append-only ring with overwrite-oldest or reject-when-full
//!   policy, dropped counter and oldest→newest iteration.
//! - [`json`]: JSON Lines export with sensitivity-based redaction.
//! - [`binary`]: compact, versioned, length-prefixed, little-endian encoding
//!   with strict, bounds-checked decoding.
//! - `chain` (feature `hash-chain`): SHA-256 hash chain via RustCrypto `sha2`
//!   for tamper *evidence* (not authentication).
//!
//! No clock is read: timestamps are caller supplied.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust
//! use embedded_sec_audit_records::{
//!     binary, json, EventKind, Field, FieldValue, FullPolicy, Ident, Outcome, Record,
//!     RecordLog, Sensitivity,
//! };
//!
//! let mut log: RecordLog<16> = RecordLog::new(FullPolicy::OverwriteOldest);
//! let record = Record::new(1_000, EventKind::OPERATION_COMPLETED, Outcome::Success)
//!     .with_actor(Ident::new("operator-1", Sensitivity::Internal)?)
//!     .with_field(Field::new("bytes_tx", FieldValue::U64(128), Sensitivity::Public)?)?;
//! let seq = log.append(record)?;
//! assert_eq!(seq, 0);
//!
//! let mut text = [0u8; 512];
//! let mut out = json::SliceWriter::new(&mut text);
//! json::write_json_lines(&mut out, log.iter(), &json::ExportPolicy::default())
//!     .map_err(|_| embedded_sec_audit_records::Error::Encoding)?;
//!
//! let mut bytes = [0u8; 2 * binary::MAX_FRAME_LEN];
//! let n = binary::encode_all(log.iter(), &mut bytes)
//!     .map_err(|_| embedded_sec_audit_records::Error::Encoding)?;
//! let (decoded, _) = binary::decode(&bytes[..n])
//!     .map_err(|_| embedded_sec_audit_records::Error::Encoding)?;
//! assert_eq!(Some(&decoded), log.oldest());
//! # Ok::<(), embedded_sec_audit_records::Error>(())
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod binary;
#[cfg(feature = "hash-chain")]
pub mod chain;
mod error;
pub mod json;
mod log;
mod record;

pub use error::{DecodeError, EncodeError, Error};
pub use log::{FullPolicy, RecordLog};
pub use record::{
    is_valid_key, EventKind, Field, FieldKey, FieldValue, Ident, Outcome, Record, Sensitivity,
    ShortText, MAX_FIELDS, MAX_IDENT_LEN, MAX_KEY_LEN, MAX_TEXT_LEN,
};
