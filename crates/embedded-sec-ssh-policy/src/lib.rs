//! `embedded-sec-ssh-policy`: reads the unencrypted start of an SSH connection
//! from bytes the caller already has, rates the offered algorithms, and computes
//! what two peers would negotiate.
//!
//! **This crate opens no connection and sends nothing.** The input is an
//! authorised capture or the caller's own connection: the bytes of one
//! direction, reassembled, from the beginning.
//!
//! ```rust
//! use embedded_sec_ssh_policy::{
//!     assess_identification, assess_offer, Finding, Identification, KexInit, Packet, Role,
//!     SshPolicy,
//! };
//!
//! /// Prints what a server offers.
//! fn audit(stream: &[u8]) -> Result<(), embedded_sec_ssh_policy::Error> {
//!     let (identification, rest) = Identification::parse(stream, Role::Server)?;
//!     // The software text is untrusted; its `Display` escapes it.
//!     println!("server claims to be {}", identification.software());
//!
//!     let (packet, _) = Packet::parse(rest)?;
//!     let offer = KexInit::parse(packet.payload())?;
//!
//!     let report = |finding: Finding<'_>| println!("{:?} {finding}", finding.severity());
//!     assess_identification(&identification, report);
//!     assess_offer(&offer, Role::Server, &SshPolicy::new(), report);
//!     Ok(())
//! }
//! # assert!(audit(b"SSH-2.0-Example\r\n").is_err());
//! ```
//!
//! # What the findings mean
//!
//! - **Offered is not used.** A server that offers a weak algorithm uses it only
//!   with a client that asks for it. [`negotiate`] tells what two given offers
//!   lead to.
//! - **Unknown is not fine.** Names missing from the tables are reported as
//!   [`Finding::UnknownAlgorithm`]. [`Rating::Acceptable`] means that the cited
//!   sources say nothing against a name; it is not a recommendation.
//! - **A KEXINIT does not show everything.** It says nothing about the size of an
//!   RSA key or of a Diffie-Hellman group, the host key itself, authentication
//!   methods, or whether the software is patched.
//! - **The input is not authenticated.** Somebody on the path may have changed
//!   it. The peers notice when the key exchange ends; an observer does not.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod algorithm;
mod error;
mod finding;
mod ident;
mod kexinit;
mod namelist;
mod negotiate;
mod packet;
mod policy;
mod printable;

pub use algorithm::{
    classify_cipher, classify_compression, classify_host_key, classify_key_exchange, classify_mac,
    rate, Category, CipherInfo, CipherMode, CompressionInfo, HostKeyInfo, HostKeyKind,
    HostKeyNeed, KexMarker, KeyExchangeInfo, KeyExchangeName, MacInfo, MacMode, Rating,
};
pub use error::Error;
pub use finding::{Direction, Finding, Offer, Severity};
pub use ident::{Identification, ProtocolVersion, MAX_IDENTIFICATION_LEN, MAX_PREAMBLE_LEN};
pub use kexinit::{Directional, KexInit, SSH_MSG_KEXINIT};
pub use namelist::{NameList, MAX_NAMES, MAX_NAME_LEN};
pub use negotiate::{negotiate, Choice, FailureReason, Negotiation};
pub use packet::{Packet, MAX_PACKET_LEN};
pub use policy::{assess_identification, assess_offer, SshPolicy};
pub use printable::Printable;

/// Who sent the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// The side that opened the connection.
    Client,
    /// The side that accepted it.
    Server,
}
