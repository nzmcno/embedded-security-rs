//! `embedded-sec-can-observation`: bounded, receive-only CAN / CAN FD frame metadata
//! statistics, bus-load estimation and error-state findings, for authorized defensive
//! monitoring.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate processes caller-supplied [`FrameMeta`] values (identifier, DLC, payload length,
//! FD flags, timestamp) and never stores payload bytes. A [`CanObserver`] keeps per-identifier
//! statistics ([`IdStats`]) in a fixed table and evaluates frames against a [`CanPolicy`]
//! (known identifiers, expected periods and DLCs). It produces typed [`CanFinding`]s and also
//! ingests controller error frames and fault-confinement state.
//!
//! Hardware note: a real bus needs a CAN controller and an external transceiver. The
//! ESP32-S3 TWAI controller supports classic CAN only. This crate is portable metadata
//! analysis and contains no driver.
//!
//! ```rust
//! use embedded_sec_can_observation::{CanId, CanObserver, CanPolicy, FrameMeta, IdRule};
//!
//! let engine = CanId::standard(0x123).unwrap();
//! let rules = [IdRule::new(engine).with_period(10_000, 500)];
//! let mut observer: CanObserver<'_, 16> = CanObserver::new(CanPolicy::new(&rules));
//!
//! for (i, t) in [0u64, 10_000, 20_000].iter().enumerate() {
//!     let f = FrameMeta::classic(engine, 2, &[i as u8, 0], *t).unwrap();
//!     assert!(observer.observe_frame(&f).is_empty());
//! }
//! // 15 ms gap instead of 10 ms ± 0.5 ms.
//! let late = FrameMeta::classic(engine, 2, &[3, 0], 35_000).unwrap();
//! assert!(observer.observe_frame(&late).contains_code("CAN-PERIOD-DEVIATION"));
//! // Unknown identifier.
//! let other = FrameMeta::classic(CanId::standard(0x7FF).unwrap(), 0, &[], 36_000).unwrap();
//! assert!(observer.observe_frame(&other).contains_code("CAN-UNKNOWN-ID"));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod bus_error;
#[cfg(feature = "embedded-can")]
mod embedded_can_adapter;
mod error;
mod finding;
mod frame;
mod id;
mod observer;
mod policy;
mod stats;
mod timing;

pub use bus_error::{BusErrorKind, ControllerStatus, ErrorCounters, ErrorState};
pub use error::Error;
pub use finding::{CanFinding, FindingClass, Findings, Severity, MAX_FINDINGS};
pub use frame::{dlc_to_len, FdFlags, FrameKind, FrameMeta};
pub use id::CanId;
pub use observer::CanObserver;
pub use policy::{CanPolicy, IdRule, PeriodRule};
pub use stats::IdStats;
pub use timing::{frame_bits, frame_duration_ns, BusTiming, FrameBits, StuffingAssumption};
