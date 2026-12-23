//! `embedded-sec-crl-inspect`: bounded, allocation-free inspection of
//! supplied X.509 CRLs (RFC 5280 §5) and lookup of certificates in them, for
//! authorized, defensive use on embedded targets and offline tools.
//!
//! - [`parse_crl`] decodes one DER `CertificateList` into a borrowed [`Crl`].
//! - [`Crl::lookup`] answers "is this certificate listed?" with a [`Lookup`]
//!   that carries every known reason to distrust the answer.
//! - [`assess()`] reports deviations from RFC 5280 as [`Finding`]s with stable
//!   codes.
//!
//! # This crate does not verify the CRL signature
//!
//! Anyone can write a CRL that omits a revoked certificate. Until the caller
//! has verified the signature with an established implementation, an absent
//! entry means nothing, and [`Crl::lookup`] says so: it answers
//! [`Lookup::Inconclusive`], never [`Lookup::NotListed`].
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_crl_inspect::{parse_crl, Integer, Lookup, LookupQuery};
//!
//! let crl = parse_crl(crl_der)?;
//! // ... verify crl.signature_value() over crl.tbs_der() here ...
//! let serial = Integer::from_der_content(certificate_serial)?;
//! let query = LookupQuery::new(serial, certificate_issuer_der, now_unix)
//!     .signature_verified_by_caller();
//! match crl.lookup(&query) {
//!     Lookup::NotListed => { /* no revocation known to this CRL */ }
//!     Lookup::Listed { entry, .. } => { /* revoked: entry.reason */ }
//!     other => { /* status unknown: other.caveats() */ }
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod assess;
mod crl;
mod der;
mod entry;
mod error;
mod extension;
mod finding;
mod integer;
mod lookup;
mod name;
mod oid;
mod time;

pub use assess::{assess, AssessPolicy};
pub use crl::{parse_crl, Crl, CrlVersion, DuplicateCheck};
pub use entry::{EntryStats, RevokedEntries, RevokedEntry};
pub use error::Error;
pub use extension::{
    AuthorityKeyIdentifier, CrlExtensions, CrlReason, IssuingDistributionPoint, ReasonFlags,
    MAX_EXTENSIONS,
};
pub use finding::{Finding, Findings, Severity, MAX_FINDINGS};
pub use integer::Integer;
pub use lookup::{Caveat, Caveats, Lookup, LookupQuery};
pub use name::{
    DirectoryNames, EntryIssuer, GeneralNames, MAX_GENERAL_NAMES, MAX_NAME_ATTRIBUTES,
};
pub use oid::{Oid, SignatureAlgorithm};
pub use time::{CrlTime, TimeEncoding};
