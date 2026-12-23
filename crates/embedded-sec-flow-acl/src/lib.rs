//! `embedded-sec-flow-acl`: an allocation-free, first-match allow/deny evaluator
//! for *observed* flow tuples, plus static analysis that points out mistakes in
//! the rule set itself.
//!
//! **This crate returns verdicts; it does not enforce them.** It never
//! intercepts, blocks, rewrites or injects packets. Acting on a [`Verdict`] is
//! the caller's job.
//!
//! ```rust
//! use embedded_sec_flow_acl::{Action, Direction, Finding, Flow, RuleSet, Transport};
//!
//! let policy: RuleSet<8> = RuleSet::parse(
//!     "default deny
//!      allow dir in proto tcp src 198.51.100.0/24 dport 22  # admin network
//!      deny  dir in proto tcp dport 22
//!      allow dir out proto udp dport 53",
//! )?;
//!
//! let flow = Flow::new(
//!     Direction::In,
//!     "203.0.113.9".parse()?,
//!     "192.0.2.1".parse()?,
//!     Transport::tcp(50_000, 22),
//! )?;
//! let verdict = policy.evaluate(&flow);
//! assert_eq!(verdict.action(), Action::Deny);
//! assert_eq!(verdict.matched_rule(), Some(1));
//!
//! let mut findings = Vec::new();
//! policy.analyze(|finding| findings.push(finding));
//! // The first rule is an exception to the second one, on purpose.
//! assert_eq!(findings, [Finding::Generalizing { rule: 1, of: 0 }]);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Semantics worth knowing
//!
//! - **Order.** Rules are tried in insertion order; the first match decides, else
//!   the default action. Rule indices are zero-based.
//! - **IPv4-mapped IPv6 is not IPv4.** `::ffff:192.0.2.1` is an IPv6 address and
//!   is not matched by a rule for `192.0.2.0/24`. A flow recorded in that form
//!   would bypass IPv4 deny rules: check [`Flow::has_ipv4_mapped_address`], and
//!   see [`Flow::canonical`] for when to normalise.
//! - **Fragments and hidden ports.** Only the first fragment of a packet carries
//!   ports. Describe the others with [`Transport::Protocol`] or
//!   [`Transport::Unknown`], never with port `0`. A rule that names ports never
//!   matches such a flow. A skipped *deny* that might have applied turns a later
//!   allow into a deny ([`Basis::PossibleDeny`]).
//!
//! # Rule text
//!
//! One statement per line, words separated by spaces or tabs, `#` starts a
//! comment. Keywords are lower case. Lines end with LF or CRLF; other line breaks,
//! control characters except TAB, and Unicode bidirectional controls are errors,
//! also in comments.
//!
//! ```text
//! default (allow | deny)                      at most once; deny if absent
//! (allow | deny) [clause ...]                 each clause at most once, any order
//!
//! dir   in | out | any
//! proto tcp | udp | icmp | icmpv6 | any | 0-255
//! src   any | address | address/prefix        host bits must be zero
//! dst   any | address | address/prefix
//! sport any | port | first-last               proto tcp or udp only
//! dport any | port | first-last
//! ```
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

mod analysis;
mod decimal;
mod error;
mod flow;
mod net;
mod parser;
mod ports;
mod relation;
mod rule;
mod ruleset;

pub use analysis::{Finding, Severity};
pub use error::Error;
pub use flow::{Direction, Flow, IpProtocol, Transport};
pub use net::{Ipv4Cidr, Ipv6Cidr, Net};
pub use parser::{ParseError, ParseErrorKind};
pub use ports::PortRange;
pub use relation::Relation;
pub use rule::{Action, Rule, RuleBuilder, RuleMatch};
pub use ruleset::{Basis, RuleSet, Verdict};
