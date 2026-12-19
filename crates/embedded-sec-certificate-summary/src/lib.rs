//! `embedded-sec-certificate-summary`: bounded, allocation-free extraction of
//! X.509 certificate metadata for authorized, defensive inspection on
//! embedded targets.
//!
//! [`parse_certificate`] walks one DER-encoded certificate (RFC 5280 §4.1)
//! and returns a fixed-size [`CertificateSummary`]: version, serial,
//! signature algorithm, issuer/subject (bounded raw DER plus commonName),
//! validity as Unix seconds, public-key algorithm and size, basicConstraints,
//! keyUsage, extendedKeyUsage, subjectAltName counts and DNS names, a
//! self-issued indicator and (feature `fingerprint`) a SHA-256 fingerprint.
//!
//! **Out of scope:** signature verification, chain building, revocation and
//! trust decisions. Use an established validator such as `rustls-webpki` for
//! those; this crate only summarises.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_certificate_summary::parse_certificate;
//!
//! let summary = parse_certificate(der_bytes)?;
//! if let Some(san) = &summary.subject_alt_names {
//!     for name in san.dns_names() {
//!         let _ = name.as_str();
//!     }
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod bounded;
mod der;
mod error;
mod oid;
mod parse;
mod summary;
mod time;

pub use bounded::BoundedBytes;
pub use error::Error;
pub use oid::{NamedCurve, PublicKeyAlgorithm, SignatureAlgorithm};
pub use parse::parse_certificate;
pub use summary::{
    BasicConstraints, CertificateSummary, CertificateVersion, ExtendedKeyUsage, KeyUsage,
    NameSummary, PublicKeySummary, SubjectAltNames, Validity, MAX_CN_LEN, MAX_DNS_NAMES,
    MAX_DNS_NAME_LEN, MAX_EKU_ENTRIES, MAX_EXTENSIONS, MAX_NAME_ATTRIBUTES, MAX_NAME_LEN,
    MAX_OID_LEN, MAX_SAN_ENTRIES, MAX_SERIAL_LEN,
};

/// SHA-256 over `der` (the complete certificate encoding), using RustCrypto
/// `sha2`. This is the conventional certificate fingerprint; it says nothing
/// about the certificate's validity.
#[cfg(feature = "fingerprint")]
#[must_use]
pub fn sha256_fingerprint(der: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(der);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}
