//! `embedded-sec-serial-records`: bounded framing, redaction and diagnostics for serial
//! (UART / USB CDC) byte streams, plus streaming SLIP and COBS frame decoders.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate processes **bytes**, not hardware: baud rate, parity, flow control and the UART
//! peripheral belong to an adapter. It works the same on a device (e.g. an ESP32-S3 reading a
//! target's console under an authorized assessment) and on a host analysing a capture. The
//! caller supplies chunks as they arrive, split at arbitrary points, plus a millisecond
//! timestamp per chunk.
//!
//! - [`LineFramer`]: streaming line framer with a const-generic buffer, configurable
//!   [`Delimiter`], [`OverflowPolicy`], sequence numbers, timestamps, optional
//!   [`Redaction`] and [`LineDiagnostics`] (byte classes, baud-mismatch heuristic).
//! - [`TrafficMonitor`]: idle gaps, clock regressions and burst rate per chunk arrival.
//! - [`SlipDecoder`]: RFC 1055 decoder with overflow, escape-error and resync reporting.
//! - `CobsDecoder` (feature `cobs`): bounded wrapper around the `cobs` crate's streaming
//!   state machine.
//!
//! ```rust,ignore
//! use embedded_sec_serial_records::{Delimiter, LineConfig, LineFramer, Redaction};
//!
//! const SECRETS: &[&[u8]] = &[b"password=", b"token="];
//! let redaction = Redaction::new(SECRETS)?;
//! let mut framer: LineFramer<'_, 256> =
//!     LineFramer::new(LineConfig::new(Delimiter::AnyNewline).with_redaction(redaction))?;
//! framer.feed(b"login ok password=hunter2\r\n", 1_000, |record| {
//!     // record.data == b"login ok password=*******"
//! });
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

#[cfg(feature = "cobs")]
mod cobs_stream;
mod diag;
mod error;
mod frame;
mod line;
mod redact;
mod slip;

#[cfg(feature = "cobs")]
pub use cobs_stream::CobsDecoder;
pub use diag::{LineDiagnostics, TrafficMonitor, TrafficStats};
pub use error::{Error, FrameError};
pub use frame::{Frame, FrameEvent, FrameStats};
pub use line::{Delimiter, LineConfig, LineFramer, OverflowPolicy, Record, RecordFlags};
pub use redact::{RedactOutcome, Redaction};
pub use slip::{SlipDecoder, SLIP_END, SLIP_ESC, SLIP_ESC_END, SLIP_ESC_ESC};
