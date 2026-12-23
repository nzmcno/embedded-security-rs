//! Checks which EAP methods are offered and used in a supplied 802.1X exchange.
//!
//! Give an [`Exchange`] the EAPOL frames or EAP packets of one client in the
//! order they were sent, then call [`assess`] with an [`EapPolicy`]. The crate
//! only reads; it sends nothing and has no function that builds a packet.
//!
//! Challenges, responses, hashes, nonces, keys and identities are neither stored
//! nor returned. All results are plain metadata without a reference to the
//! input.
//!
//! ```rust
//! use embedded_sec_eap_policy::{assess, EapPolicy, Exchange, Finding, Method};
//!
//! let mut exchange = Exchange::new();
//! // Request 7: MD5-Challenge (type 4) with a value of one byte.
//! exchange.observe_eap(&[1, 7, 0, 7, 4, 1, 0xAA])?;
//! // Response 7: Nak (type 3), asking for PEAP (type 25).
//! exchange.observe_eap(&[2, 7, 0, 6, 3, 25])?;
//!
//! assert!(exchange.refused().contains(Method::MD5_CHALLENGE));
//! let mut codes = 0;
//! assess(&exchange, &EapPolicy::new(), |finding| {
//!     assert!(matches!(finding, Finding::MethodBelowPolicy { .. }));
//!     codes += 1;
//! });
//! assert_eq!(codes, 1);
//! # Ok::<(), embedded_sec_eap_policy::Error>(())
//! ```
//!
//! No finding does not mean that a network is safe. Above all, the exchange does
//! not show whether the client checks the certificate of the server.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod error;
mod exchange;
mod finding;
mod identity;
mod method;
mod packet;
mod reader;
mod tls;

pub use error::Error;
pub use exchange::{Anomaly, Exchange, Switch, MAX_SWITCHES};
pub use finding::{assess, EapPolicy, Finding, Severity, Stage};
pub use identity::{Answer, IdentityClass, IdentitySet};
pub use method::{Method, MethodRating, MethodSet, Rating, MAX_VENDOR_METHODS};
pub use packet::{
    parse_eap, parse_eapol, Body, Code, EapInfo, EapolInfo, EapolKind, MethodInfo, NakInfo, TlsInfo,
};
pub use tls::{Side, TlsHello, TlsVersion, TlsVersionSet};
