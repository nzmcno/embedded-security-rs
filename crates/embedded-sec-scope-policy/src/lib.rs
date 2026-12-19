//! `embedded-sec-scope-policy`: a default-deny guardrail for defensive
//! assessment tooling. Callers describe what a human authorized for an
//! engagement — targets (IPv4/IPv6 CIDR, MAC/OUI prefixes, BLE addresses,
//! BSSIDs, SSIDs, DNS names and suffixes), explicit deny rules that win over
//! allow rules, operation kinds, a validity window and per-operation budgets
//! (total operations, declared bytes, per-target token bucket) — and ask
//! [`ScopeEnforcer::check`] / [`ScopeEnforcer::consume`] before acting.
//!
//! The crate performs no I/O, reads no clock (time is caller supplied) and
//! has no dependencies. Parsing is strict and fails closed on ambiguity.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust
//! use core::net::Ipv4Addr;
//! use embedded_sec_scope_policy::{
//!     AuthorizationScope, Decision, DenyReason, DnsName, Ipv4Cidr, Matcher, Operation,
//!     OperationBudget, OperationSet, RateLimit, ScopeEnforcer, Target, TargetRule,
//!     ValidityWindow,
//! };
//!
//! let allow = [
//!     TargetRule::new(
//!         Matcher::Ipv4(Ipv4Cidr::parse("192.0.2.0/24")?),
//!         OperationSet::of(Operation::PassiveObserve).with(Operation::ServiceProbe),
//!     ),
//!     TargetRule::new(
//!         Matcher::DnsSuffix(DnsName::new("example.test")?),
//!         OperationSet::of(Operation::ActiveQuery),
//!     ),
//! ];
//! let deny = [TargetRule::all_ops(Matcher::Ipv4(Ipv4Cidr::parse("192.0.2.1/32")?))];
//! let budgets = [
//!     OperationBudget::new(Operation::PassiveObserve, 1_000, u64::MAX),
//!     OperationBudget::new(Operation::ServiceProbe, 10, 4_096)
//!         .with_rate(RateLimit::new(2, 1, 1_000)?),
//! ];
//! let window = ValidityWindow::new(0, 86_400_000)?;
//! let scope = AuthorizationScope::new("ENG-2026-001", window, &allow, &deny, &budgets)?;
//! let mut guard: ScopeEnforcer<'_, 16> = ScopeEnforcer::new(scope);
//!
//! let host = Target::Ipv4(Ipv4Addr::new(192, 0, 2, 10));
//! assert_eq!(guard.consume(&host, Operation::ServiceProbe, 5, 64), Decision::Allowed);
//! let gateway = Target::Ipv4(Ipv4Addr::new(192, 0, 2, 1));
//! assert_eq!(
//!     guard.consume(&gateway, Operation::PassiveObserve, 5, 0),
//!     Decision::Denied(DenyReason::ExplicitlyDenied)
//! );
//! # Ok::<(), embedded_sec_scope_policy::ScopeError>(())
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod dns;
mod enforcer;
mod error;
mod link;
mod net;
mod scope;
mod target;

pub use dns::{DnsName, MAX_DNS_NAME_LEN, MAX_LABEL_LEN};
pub use enforcer::{ScopeEnforcer, Usage};
pub use error::ScopeError;
pub use link::{BleAddrKind, BleAddress, MacAddr, MacPrefix, Ssid};
pub use net::{Ipv4Cidr, Ipv6Cidr};
pub use scope::{
    AuthorizationScope, Decision, DenyReason, OperationBudget, RateLimit, ValidityWindow,
    MAX_ENGAGEMENT_ID_LEN,
};
pub use target::{Matcher, Operation, OperationSet, Target, TargetRule};
