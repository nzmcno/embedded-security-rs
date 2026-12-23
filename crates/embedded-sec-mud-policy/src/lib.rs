//! `embedded-sec-mud-policy`: an allocation-free model of Manufacturer Usage Description
//! (MUD) files, RFC 8520. It reports problems in a file and evaluates observed flows
//! against it.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! - **It does not verify the file's signature.** That is a detached CMS file (RFC 8520
//!   section 13). Results carry a caveat unless the caller states that it was verified.
//! - **It does not enforce anything** and does not download, parse JSON or resolve names. The
//!   caller fills [`MudFile`] from the JSON text and answers questions through a [`Resolver`].
//! - **It does not guess.** `my-controller`, `local-networks`, a DNS name or an unknown
//!   initiator that could change the result gives [`Outcome::Undetermined`], which names
//!   what is missing.
//!
//! ```rust
//! use embedded_sec_mud_policy::{
//!     Ace, Acl, Action, Basis, Class, ClassEntry, ClassTable, Direction, EntryRef, Flow,
//!     L4Match, MudFile, MudMatch, Network, Outcome, PortMatch, Reason, SignatureStatus,
//!     Transport,
//! };
//!
//! // "The device may talk to its controller on TCP port 8883."
//! const FROM: &[Ace<'static>] = &[Ace::new("control", Action::Accept)
//!     .with_mud(MudMatch::new().with_my_controller())
//!     .with_l4(L4Match::Tcp {
//!         source: None,
//!         destination: Some(PortMatch::Eq(8883)),
//!         direction_initiated: None,
//!     })];
//! const ACLS: &[Acl<'static>] = &[Acl::new("from", None, FROM)];
//! const URL: &str = "https://bulb.example.com/model-a";
//! const FILE: MudFile<'static> = MudFile::new(1, URL, "2026-01-01T00:00:00Z", true)
//!     .with_from_device_policy(&["from"])
//!     .with_acls(ACLS);
//!
//! let flow = Flow::new(
//!     "192.0.2.10".parse()?,
//!     "192.0.2.5".parse()?,
//!     Transport::Tcp { thing_port: 50_000, remote_port: 8883 },
//! )?
//! .with_direction(Direction::FromDevice);
//!
//! // Nobody said which hosts are controllers of this device.
//! let unknown = FILE.evaluate(&flow, &ClassTable::new(&[]), SignatureStatus::NotVerified);
//! assert_eq!(
//!     unknown.outcome(),
//!     Outcome::Undetermined {
//!         reason: Reason::Unresolved(Class::MyController { mud_url: URL }),
//!         entry: Some(EntryRef { acl: 0, ace: 0 }),
//!     }
//! );
//!
//! let hub: [Network; 1] = ["192.0.2.5/32".parse()?];
//! let entries = [ClassEntry::new(Class::MyController { mud_url: URL }, &hub)];
//! let known = FILE.evaluate(&flow, &ClassTable::new(&entries), SignatureStatus::NotVerified);
//! assert_eq!(
//!     known.outcome(),
//!     Outcome::PermittedByFile(Basis::Entry(EntryRef { acl: 0, ace: 0 }))
//! );
//! assert!(known.caveat().is_some());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod acl;
mod analysis;
mod evaluate;
mod file;
mod finding;
mod flow;
mod network;
mod resolve;
mod text;

pub use acl::{
    Ace, Acl, AclType, Action, Defect, Direction, IpMatch, L4Match, MudMatch, PortMatch,
};
pub use evaluate::{Basis, EntryRef, Evaluation, Outcome, Reason, SignatureStatus};
pub use file::{
    Limit, MudFile, DEFAULT_CACHE_VALIDITY_HOURS, MAX_ACES, MAX_ACLS, MAX_REFERENCES,
    SUPPORTED_VERSION,
};
pub use finding::{Finding, Severity};
pub use flow::{Flow, FlowError, Transport};
pub use network::{IpFamily, Network, NetworkError};
pub use resolve::{
    Class, ClassEntry, ClassTable, Membership, Resolver, DNS_CONTROLLER, NTP_CONTROLLER,
};
pub use text::mud_url_authority;
