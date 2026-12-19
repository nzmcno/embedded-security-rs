//! `embedded-sec-protocol-identify`: deterministic identification of
//! supported protocols from the first bytes of a supplied TCP or UDP payload,
//! with a confidence level and the exact rule and byte range that matched.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! Principles:
//!
//! - **No guessing.** Data no matcher recognises is reported as unknown.
//! - **Ports are hints, never evidence.** A port hint only sets
//!   [`Match::port_hint_consistent`] and breaks ranking ties.
//! - **Table-driven and documented.** One pure matcher per protocol, each
//!   citing the specification section it paraphrases; callers can disable
//!   matchers with [`MatcherSet`].
//! - **Bounded.** No allocation, no recursion, every scan length-limited.
//!
//! # Example
//!
//! ```rust,ignore
//! use embedded_sec_protocol_identify::{identify, Config, Input, Protocol, Transport};
//!
//! let input = Input::new(b"SSH-2.0-ExampleSSH_1.0\r\n")
//!     .with_transport(Transport::Tcp)
//!     .with_port_hint(2222);
//! let id = identify(&input, &Config::DEFAULT);
//! let best = id.best().unwrap();
//! assert_eq!(best.protocol, Protocol::Ssh);
//! // best.confidence == Confidence::Certain, best.port_hint_consistent == Some(false)
//! ```
//!
//! Authorized, defensive, offline use on supplied data only.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod identify;
mod matchers;
mod types;

pub use identify::{check, identify, Config, Identification, MatcherSet, MAX_CANDIDATES};
pub use types::{Confidence, Evidence, Input, Match, Protocol, Transport};
