//! `embedded-sec-report-export`: allocation-free streaming report output for
//! embedded security assessment tools.
//!
//! * [`JsonWriter`] — RFC 8259 JSON over any [`core::fmt::Write`], with a
//!   nesting state machine that rejects calls which would produce invalid
//!   JSON (key outside an object, value without key, unbalanced end, second
//!   top-level value, depth above the `DEPTH` const generic).
//! * [`CborEncoder`] — minimal RFC 8949 CBOR encoder (major types 0–5 and
//!   false/true/null/undefined) into `&mut [u8]`, shortest-form heads,
//!   atomic item writes, definite-length container tracking.
//! * [`TableWriter`] — aligned plain-text tables with bounded column widths
//!   and terminal-control sanitisation.
//! * [`Scalar`] — one value type shared by all three, and [`SliceWriter`], a
//!   `core::fmt::Write` sink over a byte buffer.
//!
//! The crate decides nothing about *what* is exported: redact identifiers
//! before handing them to a writer.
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

pub mod cbor;
mod error;
pub mod json;
mod scalar;
mod sink;
pub mod text;

pub use cbor::CborEncoder;
pub use error::Error;
pub use json::{write_json_string, JsonWriter};
pub use scalar::{write_hex, Scalar};
pub use sink::SliceWriter;
pub use text::{Align, Column, TableWriter};
