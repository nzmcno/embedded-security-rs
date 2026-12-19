//! `embedded-sec-log-normalize`: bounded, allocation-free parsing and
//! normalization of single log lines, with a redacting JSON Lines export.
//!
//! Supported inputs (one line per call, borrowed `&[u8]`):
//!
//! - RFC 5424 syslog ([`parse_rfc5424`]) including STRUCTURED-DATA iteration
//!   with RFC 5424 §6.3.3 escape handling and RFC 3339 timestamps converted to
//!   Unix seconds ([`DateTime::unix_seconds`]). VERSION values other than `1`
//!   are rejected unless [`Limits::allow_unknown_rfc5424_version`] is set; an
//!   unescaped `]` in a PARAM-VALUE is tolerated and flagged
//!   ([`StructuredData::has_unescaped_bracket`]) unless
//!   [`Limits::strict_sd_param_escapes`] is set.
//! - RFC 3164 BSD syslog ([`parse_rfc3164`]) — **heuristic**, best effort.
//! - ESP-IDF console log lines ([`parse_esp_idf`]) such as `I (1234) wifi: up`,
//!   with leading/trailing ANSI colour codes stripped.
//! - logfmt `key=value` lines ([`parse_logfmt`]).
//!
//! Every format converts into a common [`NormalizedRecord`] (severity, time,
//! source, message, fields). [`write_json_line`] exports a record as one JSON
//! object per line through `core::fmt::Write`, escaping control characters and
//! replacing values of caller-listed keys (e.g. `password`) with `"[REDACTED]"`.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_log_normalize::{normalize, write_json_line, ExportPolicy, Limits};
//!
//! let rec = normalize(b"level=warn msg=\"low battery\" token=abc", &Limits::DEFAULT)?;
//! let mut out = String::new();
//! write_json_line(&rec, &ExportPolicy::new(&[b"token"]), &mut out)?;
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod cursor;
mod error;
mod esp_idf;
mod export;
mod limits;
mod logfmt;
mod record;
mod rfc3164;
mod rfc5424;
mod severity;
mod text;
mod time;

pub use error::{HeaderField, ParseError};
pub use esp_idf::{parse_esp_idf, EspIdfRecord, MAX_ESP_TAG_LEN};
pub use export::{write_json_line, ExportPolicy, ExportStats, REDACTED};
pub use limits::Limits;
pub use logfmt::{parse_logfmt, LogfmtLine, LogfmtPair, LogfmtPairs};
pub use record::{detect_format, normalize, Field, Fields, LogFormat, NormalizedRecord, Source};
pub use rfc3164::{parse_rfc3164, Rfc3164Record, MAX_TAG_LEN};
pub use rfc5424::{
    parse_rfc5424, Rfc5424Record, SdElement, SdElements, SdParam, SdParams, StructuredData,
    MAX_APP_NAME_LEN, MAX_HOSTNAME_LEN, MAX_MSG_ID_LEN, MAX_PROC_ID_LEN, MAX_SD_NAME_LEN,
};
pub use severity::{Facility, Severity};
pub use text::{Escapes, Text, TextBytes};
pub use time::{days_from_civil, parse_rfc3339, DateTime, RecordTime, Timestamp};
