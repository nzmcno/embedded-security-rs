//! `embedded-sec-tls-policy`: evaluate observed (D)TLS session parameters
//! and certificate metadata against an explicit, caller-supplied policy,
//! producing typed findings. For authorized, defensive assessment of
//! sessions the operator may inspect; it performs no network I/O and no
//! cryptography.
//!
//! - [`evaluate_session`]: protocol version (RFC 8996, RFC 7568, RFC 6176),
//!   cipher suite (NULL, EXPORT, RC4 per RFC 7465, DES/3DES, anonymous,
//!   MD5 MAC, CBC-SHA1 and no-forward-secrecy advisories), key-exchange
//!   group, handshake signature scheme (RFC 9155), ALPN and SNI.
//! - [`evaluate_certificate`]: validity with clock skew, validity length,
//!   key size, weak signature hash, SAN presence, hostname (RFC 6125 /
//!   RFC 9525 wildcard rules), self-issued leaf, CA flag on leaf.
//!
//! Time is always supplied by the caller. Findings go into a fixed-capacity
//! [`Findings`] list.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_tls_policy::*;
//!
//! let policy = TlsPolicy::recommended();
//! let mut findings = Findings::<16>::new();
//! let params = NegotiatedParams::new(0x0303, 0xC02F).with_named_group(29).with_sni(true);
//! evaluate_session(&params, &policy, &mut findings);
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod cipher;
mod error;
mod evaluate;
mod facts;
mod finding;
mod group;
mod hostname;
mod policy;
mod protocol;
mod sigscheme;

pub use cipher::{
    classify_cipher_suite, BulkCipher, CipherSuiteInfo, IanaRecommendation, KeyExchange,
    MacAlgorithm,
};
pub use error::Error;
pub use evaluate::{evaluate_certificate, evaluate_cipher_suite, evaluate_session, MAX_DNS_NAMES_CHECKED};
pub use facts::{
    CertificateContext, CertificateFacts, ChainPosition, NegotiatedParams, PublicKeyInfo,
    SignatureAlgorithm,
};
pub use finding::{Finding, FindingKind, Findings, Severity};
pub use group::{classify_named_group, GroupFamily, NamedGroupInfo};
pub use hostname::{
    hostname_matches, validate_reference_hostname, ReferenceKind, MAX_HOSTNAME_LEN, MAX_LABEL_LEN,
};
pub use policy::TlsPolicy;
pub use protocol::ProtocolVersion;
pub use sigscheme::{classify_signature_scheme, SchemeHash, SignatureSchemeInfo};
