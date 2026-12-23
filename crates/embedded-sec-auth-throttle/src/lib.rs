//! `embedded-sec-auth-throttle`: limits online guessing against a device's own
//! login, PIN entry or pairing surface.
//!
//! The crate decides *whether an attempt may take place now* and defines the
//! bytes that make this decision survive a power cycle. It never sees a
//! credential, reads no clock, does not sleep and does not touch storage.
//!
//! # Count first, then check
//!
//! If a failure is recorded after the comparison, an attacker cuts the power in
//! between and has unlimited tries. Here [`Throttle::begin`] counts the attempt
//! as failed, and the [`Permit`] to check the credential is only released after
//! the new state was stored ([`PendingWrite::persist_with`]). Only
//! [`Throttle::record_success`] takes the failure back.
//!
//! # After a reboot
//!
//! [`StoredState::decode`] reports erased, damaged and unknown content as
//! distinct errors, never as "no failures"; the caller then picks a
//! [`Recovery`]. [`Throttle::restore`] starts every running wait again in full,
//! so that rebooting does not shorten it.
//!
//! # Limits of the approach
//!
//! - **Whoever can write the storage can reset the throttle.** The checksum only
//!   detects accidents. Restoring an older copy is detected only with a
//!   monotonic counter of the caller ([`StoredState::require_sequence`]).
//! - **Every lockout can be used to lock out the owner.** Buckets and a global
//!   policy with short delays ([`Limits`]) reduce this; they do not remove it.
//! - **A success clears its whole bucket.** Accounts must not share one: whoever
//!   can log in to their own account could otherwise guess the password of
//!   another without ever waiting.
//! - Attempts cause storage writes. Refused attempts do not.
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

mod clock;
mod error;
mod policy;
mod record;
mod throttle;

pub use clock::Now;
pub use error::{DecodeError, LockReason, PolicyError, Refusal, Scope, StalePermit};
pub use policy::{Delays, Limits, Policy, MAX_FREE_ATTEMPTS, MIN_DELAY_MS};
pub use record::{Record, Slot, StoredState, FORMAT_VERSION, MAX_BUCKETS, RECORD_LEN};
pub use throttle::{PendingWrite, Permit, Recovery, Throttle};
