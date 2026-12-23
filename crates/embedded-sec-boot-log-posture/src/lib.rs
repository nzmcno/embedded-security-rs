//! `embedded-sec-boot-log-posture`: heuristic, read-only extraction of security-relevant
//! facts from **supplied** ESP32-S3 console log lines (ROM, ESP-IDF second-stage
//! bootloader, application start-up) that an authorized assessor captured.
//!
//! Two rules shape the whole API:
//!
//! 1. **A missing message is never proof.** Log levels can suppress any message, so those
//!    findings say "not reported" and are at most [`Confidence::Medium`].
//! 2. **Log text can be forged.** An application can print a line that imitates the
//!    bootloader. Every fact records the [`Stage`] it was seen in, and security claims
//!    seen after the application **visibly** started are [`Confidence::Low`]. An
//!    application that hides its start-up logs or imitates a reset can still reach
//!    [`Confidence::Medium`] (README, "Limitations"). No security claim is ever
//!    [`Confidence::High`]. The eFuses are the authority, not the log.
//!
//! Every recognised message carries a [`Citation`] to the ESP-IDF v6.1.1 source line or
//! documentation it was taken from. No line text is stored beyond the bounded fields of
//! [`Fact`].
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_boot_log_posture::{AnalyzerConfig, BootLogAnalyzer, CaptureStart};
//!
//! let config = AnalyzerConfig::new().with_capture_start(CaptureStart::BeforeReset);
//! let mut analyzer = BootLogAnalyzer::<64>::new(config);
//! analyzer.push_log(captured_bytes);
//! for record in analyzer.facts() {
//!     println!("{:?} {} {:?}", record.stage, record.confidence, record.fact);
//! }
//! for finding in analyzer.report().iter() {
//!     println!("{} [{}] {}", finding.code, finding.severity(), finding.code.description());
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod analyzer;
mod clean;
mod fact;
mod finding;
mod prefix;
mod rules;
mod scan;
mod stage;
mod text;

pub use analyzer::{
    AnalyzerConfig, BootLogAnalyzer, CaptureStart, FactRecord, LineStats, MAX_REPEAT_BOOTS,
    MIN_REPEAT_BOOTS,
};
pub use clean::MAX_LINE;
pub use fact::{
    BootMode, Fact, FlashEncryptionMessage, OtaMessage, PartitionRow, PartitionSlot,
    ResetReason, SecureBootMessage, SecurityControl,
};
pub use finding::{Evidence, Finding, FindingCode, Report, Severity};
pub use rules::{citations, Basis, Citation, Emitter};
pub use stage::{Confidence, Stage};
pub use text::Text;
