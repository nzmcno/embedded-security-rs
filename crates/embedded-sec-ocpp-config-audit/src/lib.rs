//! `embedded-sec-ocpp-config-audit`: judges the settings of a charging station for electric
//! vehicles: the keys of OCPP 1.6, the variables of OCPP 2.0.1 and 2.1, and the network
//! connection profiles. The owner or operator of the station supplies them.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate opens no connection and sends no OCPP message. Findings name settings of the
//! standard and the index of an entry. They never contain a name or a value from the input.
//!
//! # Example
//!
//! ```
//! use embedded_sec_ocpp_config_audit::{audit_keys, FindingKind, Findings, Key, Setup, Severity};
//!
//! let keys = [
//!     Key::new("SecurityProfile", Some("1"), false),
//!     Key::new("AllowOfflineTxForUnknownId", Some("true"), false),
//! ];
//! let setup = Setup::new().with_central_system("ws://csms.example.test/ocpp");
//! let findings: Findings<32> = audit_keys(&keys, &setup);
//!
//! assert!(findings.contains(FindingKind::ProfileBasic));
//! assert!(findings.contains(FindingKind::UnknownOffline));
//! assert_eq!(findings.highest_severity(), Some(Severity::High));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod audit;
mod finding;
mod input;
mod item;
mod name;
mod rules;
mod secret;
mod side;
mod slots;
mod value;

pub use finding::{Finding, FindingKind, Findings, Place, Severity};
pub use input::{Attribute, ConnectionProfile, Key, Mutability, Setup, Variable};
pub use item::{Fact, Item};

/// Judges the keys of a station with OCPP 1.6.
///
/// Supply every key of the answer to `GetConfiguration`, asked without a list of keys. If
/// the station answers in parts, supply all of them together. At most 4096 keys are read.
/// At most `N` findings are stored, see [`Findings::dropped`].
#[must_use]
pub fn audit_keys<const N: usize>(keys: &[Key<'_>], setup: &Setup<'_>) -> Findings<N> {
    let mut findings = Findings::new();
    audit::audit(Some(keys), None, setup, &mut |finding| {
        findings.push(finding);
    });
    findings
}

/// Judges the variables and connection profiles of a station with OCPP 2.0.1 or 2.1.
///
/// Supply all parts of a full report. A report of OCPP 2.0.1 does not contain the
/// connection profiles, so supply them as they were set. At most 4096 variables and 16
/// connection profiles are read.
#[must_use]
pub fn audit_variables<const N: usize>(
    variables: &[Variable<'_>],
    profiles: &[ConnectionProfile<'_>],
    setup: &Setup<'_>,
) -> Findings<N> {
    let mut findings = Findings::new();
    audit::audit(None, Some((variables, profiles)), setup, &mut |finding| {
        findings.push(finding);
    });
    findings
}

/// Judges a station that can speak OCPP 1.6 and 2.x, and compares the settings of both.
#[must_use]
pub fn audit_both<const N: usize>(
    keys: &[Key<'_>],
    variables: &[Variable<'_>],
    profiles: &[ConnectionProfile<'_>],
    setup: &Setup<'_>,
) -> Findings<N> {
    let mut findings = Findings::new();
    audit::audit(
        Some(keys),
        Some((variables, profiles)),
        setup,
        &mut |finding| findings.push(finding),
    );
    findings
}
