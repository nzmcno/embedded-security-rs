//! `embedded-sec-matter-onboarding-audit`: a manufacturing-QA audit of a Matter
//! onboarding payload that the caller supplies as text, either the content of
//! the QR code (`MT:` plus Base-38) or the 11- or 21-digit manual pairing code.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # The passcode stays inside
//!
//! The passcode is the shared secret of Matter commissioning. This crate decodes
//! it, answers three yes/no questions about it, and never gives it out: there is
//! no getter, no comparison with a caller-supplied value, no public Base-38
//! decoder, and no `Debug`, `Display`, error or finding that contains it or the
//! text it came from. The input text itself remains the caller's to protect.
//!
//! # Example
//!
//! ```
//! use embedded_sec_matter_onboarding_audit::{audit_qr_text, FindingKind, Policy};
//!
//! // The example code from the Matter SDK's getting-started guide.
//! let findings = audit_qr_text::<16>("MT:-24J0AFN00KA0648G00", &Policy::production());
//!
//! assert!(findings.contains(FindingKind::VendorIdTest));
//! assert!(findings.contains(FindingKind::PasscodeTestDefault));
//! assert!(findings.contains(FindingKind::DiscriminatorTestDefault));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod audit;
mod base38;
mod error;
mod manual;
mod passcode;
mod qr;
#[cfg(test)]
mod test_support;
mod verhoeff;

pub use audit::{
    audit_manual, audit_manual_text, audit_qr, audit_qr_text, Finding, FindingKind, Findings,
    Policy, QaMode, Severity,
};
pub use error::Error;
pub use manual::{parse_manual_code, ManualCode, MAX_MANUAL_TEXT_LEN};
pub use qr::{
    parse_qr, parse_qr_payloads, CommissioningFlow, DiscoveryCapabilities, QrPayload, QrPayloads,
    MAX_QR_TEXT_LEN,
};
