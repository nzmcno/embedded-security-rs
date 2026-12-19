//! `embedded-sec-audit-findings`: typed, bounded security findings with
//! severity, confidence, category, evidence references and an explicit
//! sensitivity marking on the subject identifier. Redaction (full, masked,
//! caller pseudonym, omitted) is applied at export time by an
//! allocation-free JSON writer over [`core::fmt::Write`].
//!
//! Intended for authorized, defensive assessment tooling: findings describe
//! observed state and its risk, never exploitation steps.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust
//! use embedded_sec_audit_findings::{
//!     json, Category, EvidenceRef, Finding, FindingCode, FindingSet, RedactionPolicy,
//!     Sensitivity, Severity, Subject, SubjectKind,
//! };
//!
//! const OPEN_NETWORK: FindingCode = match FindingCode::new("WIFI-SEC-001") {
//!     Ok(c) => c,
//!     Err(_) => panic!("invalid code literal"),
//! };
//!
//! let subject = Subject::new(SubjectKind::Bssid, "02:00:00:00:00:01", Sensitivity::Personal)?;
//! let finding = Finding::new(OPEN_NETWORK, Severity::High, "Open network")
//!     .with_category(Category::Configuration)
//!     .with_subject(subject)
//!     .with_evidence(EvidenceRef::record(1, 42))?;
//!
//! let mut set: FindingSet<8> = FindingSet::new();
//! set.insert(finding)?;
//! set.sort();
//!
//! let mut buf = [0u8; 1024];
//! let mut out = json::SliceWriter::new(&mut buf);
//! json::write_finding_set(&mut out, &set, &RedactionPolicy::PRIVACY_DEFAULT)
//!     .map_err(|_| embedded_sec_audit_findings::Error::TextTooLong)?;
//! assert!(out.as_str().contains("02:00:00:**:**:**"));
//! # Ok::<(), embedded_sec_audit_findings::Error>(())
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod classify;
mod code;
mod error;
mod evidence;
mod finding;
pub mod json;
mod set;
mod subject;
mod text;

pub use classify::{Category, Confidence, Severity};
pub use code::{FindingCode, MAX_CODE_LEN};
pub use error::Error;
pub use evidence::{EvidenceRef, Locator};
pub use finding::{Finding, MAX_EVIDENCE};
pub use set::{FindingSet, InsertOutcome, SeverityCounts};
pub use subject::{
    Redacted, RedactionMode, RedactionPolicy, Sensitivity, Subject, SubjectKind,
    MAX_PSEUDONYM_LEN, MAX_SUBJECT_LEN,
};
pub use text::BoundedText;
