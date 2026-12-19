//! `embedded-sec-ntp-observation`: decode supplied NTPv3/v4 packets
//! (RFC 5905) and report anomalies without any network I/O.
//!
//! Decodes the 48-octet header (leap, version, mode, stratum, poll,
//! precision, 16.16 root delay/dispersion, reference id, four 32.32
//! timestamps), classifies extension fields and MAC presence by length
//! (never verified), recognises Kiss-o'-Death packets, and decodes mode 6
//! control and mode 7 private headers so they can be flagged (mode 7
//! "monlist" is a known amplification vector; reported as an observation
//! only). With the caller's own T1/T4 it performs the RFC 5905 §8 origin
//! ("bogus") check and computes offset and delay with overflow-safe
//! fixed-point arithmetic and documented era handling.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_ntp_observation::{assess, Exchange, NtpMessage, NtpPolicy, Timestamp};
//!
//! let msg = NtpMessage::parse(datagram)?;
//! let exchange = Exchange::new(Timestamp(t1_sent), Timestamp(t4_received));
//! let report = assess(&msg, Some(&exchange), &NtpPolicy::new(), |finding| log(finding));
//! if let Some(m) = report.measurement {
//!     let offset_ms = m.offset.to_millis();
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod analyze;
mod error;
mod packet;
mod time;

pub use analyze::{assess, Exchange, Finding, FindingKind, NtpPolicy, Report, Severity};
pub use error::Error;
pub use packet::{
    ControlHeader, ExtensionField, ExtensionFields, KissCode, LeapIndicator, MacKind, Mode,
    NtpMessage, PrivateHeader, TimePacket, TrailerSummary, CONTROL_HEADER_LEN, HEADER_LEN,
    MAX_EXTENSION_FIELDS, MAX_MAC_LEN, MIN_EXTENSION_FIELD_LEN, PRIVATE_HEADER_LEN,
};
pub use time::{
    compute_measurement, Measurement, ShortFormat, SignedFixed, Timestamp, NTP_UNIX_OFFSET_S,
};
