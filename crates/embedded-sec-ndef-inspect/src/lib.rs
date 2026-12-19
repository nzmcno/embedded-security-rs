//! `embedded-sec-ndef-inspect`: bounded, allocation-free validation and
//! defensive policy findings for NFC Forum NDEF messages and Type 2 Tag TLV
//! areas **supplied by the caller**.
//!
//! The library performs no I/O. On an ESP32-S3 (which has no NFC radio) the
//! bytes come from an external reader front end; on a host they may come from
//! a file or a USB reader. The crate:
//!
//! - iterates records with explicit limits ([`records`], [`parse_record`]);
//! - checks message structure: MB/ME, chunking, TNF constraints, trailing
//!   bytes ([`validate_message`]);
//! - interprets Text, URI and Smart Poster well-known types ([`rtd`]);
//! - walks Type 2 Tag TLV blocks ([`tlv`]);
//! - reports review-worthy content as typed findings ([`policy`]): non-HTTPS
//!   URIs, IP-literal hosts, userinfo, long URIs, Smart Poster actions,
//!   watch-listed media types (e.g. Wi-Fi credential tokens — flagged, never
//!   parsed), unexpected external types.
//!
//! `Debug` output of every view type redacts payload content.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_ndef_inspect::{policy::{assess_message, Findings, NdefPolicy}, Limits};
//!
//! // MB|ME|SR, well-known "U", prefix 0x03 "http://", "example.test"
//! let msg = [0xD1, 0x01, 0x0D, b'U', 0x03,
//!            b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b't', b'e', b's', b't'];
//! let mut findings: Findings<8> = Findings::new();
//! let summary = assess_message(&msg, &Limits::new(), &NdefPolicy::new(), &mut findings)?;
//! assert_eq!(summary.record_count, 1);
//! for f in findings.iter() {
//!     // e.g. NDEF-URI-NON-HTTPS
//!     let _ = (f.kind.code(), f.severity(), f.location.record);
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod error;
mod message;
mod record;
mod uri;

pub mod policy;
pub mod rtd;
pub mod tlv;

pub use error::{ChunkViolation, Error};
pub use message::{records, validate_message, Limits, MessageSummary, Records};
pub use record::{parse_record, Record, RecordHeader, Tnf};
