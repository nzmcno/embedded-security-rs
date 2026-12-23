//! Judges the endpoint descriptions that an OPC UA server returns.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The operator of a server supplies its endpoint list, either as typed
//! values ([`EndpointDescription`]) or as the encoded field of a GetEndpoints
//! response ([`EndpointList::decode`]). [`assess`] turns it into findings with
//! stable codes. The crate opens no connection and sends nothing.
//!
//! # No text in results
//!
//! URLs, URIs, names, policy IDs and the certificate are reduced to enum
//! values. Findings refer to endpoints and tokens by index.
//!
//! # Example
//!
//! ```rust
//! use embedded_sec_opcua_endpoint_policy::{
//!     assess, CertificatePresence, EndpointDescription, EndpointList, Findings, Policy,
//!     SecurityMode, Severity, TokenType, UserToken,
//! };
//!
//! // A password without a policy of its own: the one of the endpoint applies.
//! let tokens = [UserToken::new(TokenType::UserName)];
//! let endpoints = [
//!     EndpointDescription::new(
//!         SecurityMode::SignAndEncrypt,
//!         "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss",
//!     )
//!     .with_endpoint_url("opc.tcp://plant.example.test:4840")
//!     .with_server_certificate(CertificatePresence::Present)
//!     .with_tokens(&tokens),
//!     EndpointDescription::new(
//!         SecurityMode::None,
//!         "http://opcfoundation.org/UA/SecurityPolicy#None",
//!     )
//!     .with_endpoint_url("opc.tcp://plant.example.test:4840")
//!     .with_tokens(&tokens),
//! ];
//!
//! let mut findings = Findings::<32>::new();
//! let result = assess(&EndpointList::new(&endpoints), &Policy::new(), &mut findings);
//!
//! assert_eq!(findings.dropped(), 0);
//! assert_eq!(result.highest, Some(Severity::High));
//! assert_eq!(result.clear_text_tokens, 1);
//! let finding = findings.find_code("OPCUA-TOKEN-CLEAR-TEXT").unwrap();
//! assert_eq!(finding.endpoint, Some(1));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod assess;
mod endpoint;
mod error;
mod finding;
mod list;
mod policy;
mod protection;
mod security_policy;
mod transport;
mod wire;

pub use assess::{assess, Assessment};
pub use endpoint::{
    ApplicationType, CertificatePresence, EndpointDescription, SecurityMode, TokenType, Tokens,
    UserToken,
};
pub use error::{DecodeError, DecodeErrorKind};
pub use finding::{Finding, FindingKind, Findings, Severity};
pub use list::{DecodeLimits, EndpointList, Endpoints};
pub use policy::Policy;
pub use protection::{MessageProtection, TokenProtection};
pub use security_policy::{PolicyStatus, SecurityPolicy};
pub use transport::{TransportProfile, UrlScheme};
