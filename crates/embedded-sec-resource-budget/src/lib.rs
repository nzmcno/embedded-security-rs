//! `embedded-sec-resource-budget`: bounded resource accounting and
//! diagnostic counters for `no_std` assessment firmware.
//!
//! * [`Budget`] / [`SubBudget`] — checked consumption of operations, bytes or
//!   time units with typed [`Exhausted`] errors; sub-budgets can never exceed
//!   their parent and charge every ancestor atomically.
//! * [`Deadline`] — time allowance against a caller-supplied clock.
//! * [`WorkMeter`] — fuel-style step meter for parser loops.
//! * [`Counter`] / [`Gauge`] — saturating counters and levels with
//!   high-water marks.
//! * [`CounterRegistry`] — fixed-capacity named counters with a text
//!   snapshot (`name=value` lines) over `core::fmt::Write`.
//! * [`TokenBucket`] — overflow-safe integer rate limiter.
//!
//! The crate never reads a clock and holds no global state. All types are
//! single-owner (`&mut`); wrap them in a critical-section mutex to share
//! them with interrupt handlers.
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

mod budget;
mod counter;
mod error;
mod meter;
mod rate;
pub mod registry;

pub use budget::{Account, Budget, Deadline, SubBudget};
pub use counter::{Counter, Gauge};
pub use error::{Error, Exhausted, Resource};
pub use meter::WorkMeter;
pub use rate::TokenBucket;
pub use registry::{CounterId, CounterRegistry};
