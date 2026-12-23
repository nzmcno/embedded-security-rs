//! `embedded-sec-ble-tracker-detect`: privacy-protective detection of unwanted
//! Bluetooth LE location trackers that appear to travel with the user.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! This crate is an *anti-stalking* aid for the person carrying the scanner.
//! It answers "is an unknown tracker that is separated from its owner (or
//! whose format does not say) travelling with me?" It does not locate, follow or identify any person or
//! tracker owner, exports no addresses or payload bytes, and contains no
//! advertisement construction (no spoofing, cloning or impersonation).
//!
//! Layers:
//!
//! - [`classify()`] / [`classify_with()`]: data-driven recognition of documented
//!   tracker advertisement formats ([`BUILTIN_RULES`]: IETF DULT accessory
//!   protocol, Apple Find My, Samsung SmartTag, Tile, Google FMDN) in
//!   caller-supplied AD structures. Undocumented layouts are never guessed.
//! - [`CorrelationKey::derive`]: rotation-aware, per-session salted 32-bit
//!   FNV-1a fingerprint (non-cryptographic, in-RAM de-duplication only).
//! - [`FollowDetector`]: fixed-capacity follow rule — seen in at least K
//!   distinct caller-assigned [`LocationBucket`]s over at least T seconds in
//!   a counted state (by default separated and not indicated, see
//!   [`StateFilter`]).
//!
//! ```rust
//! use embedded_sec_ble_tracker_detect::{
//!     classify, CorrelationKey, FollowDetector, FollowPolicy, LocationBucket, SessionSalt,
//!     Sighting, TrackerFormat, SeparationState,
//! };
//!
//! // Synthetic DULT accessory in separated mode: Service Data 0xFCB2,
//! // network id 0x01, near-owner bit 0, 4-octet synthetic payload (shorter
//! // than 6 octets, so the key below is derived from the address).
//! let adv = [0x09, 0x16, 0xB2, 0xFC, 0x01, 0x00, 0xAA, 0xAA, 0xAA, 0xAA];
//! let cand = classify(&adv).expect("documented DULT layout");
//! assert_eq!(cand.format(), TrackerFormat::DultAccessory);
//! assert_eq!(cand.state(), SeparationState::Separated);
//!
//! let salt = SessionSalt::new([0x5A; 16]); // use a fresh random salt per session
//! let key = CorrelationKey::derive(&salt, &cand, &[0x02, 0, 0, 0, 0, 0x01]);
//! let mut det = FollowDetector::<16>::new(FollowPolicy::balanced()).unwrap();
//! let s = Sighting::from_candidate(0, LocationBucket(1), key, &cand);
//! let outcome = det.observe(&s).unwrap();
//! assert!(outcome.info.is_some()); // separated-mode tracker nearby (Info)
//! assert!(outcome.following.is_none());
//! ```
//!
//! Input is untrusted: nothing here panics, allocates or recurses, and all
//! work is bounded by the input length, the rule tables and `N`.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod ad;
mod classify;
mod error;
mod fingerprint;
mod follow;
mod rules;

pub use classify::{classify, classify_with, TrackerCandidate};
pub use error::{ObserveError, PolicyError};
pub use fingerprint::{CorrelationKey, KeyBasis, SessionSalt};
pub use follow::{
    Finding, FindingKind, FollowDetector, FollowPolicy, LocationBucket, Outcome, Severity,
    Sighting, StateFilter, Tracked, MAX_TRACKED_BUCKETS,
};
pub use rules::{
    Confidence, FragmentRule, Prefix, Selector, SeparationState, StateRule, TrackerFormat,
    TrackerRule, ValueSet, BUILTIN_RULES, MAX_PREFIX_LEN,
};
