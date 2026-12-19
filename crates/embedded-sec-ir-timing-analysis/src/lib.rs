//! `embedded-sec-ir-timing-analysis`: receive-only diagnostics for **already demodulated**
//! infrared remote-control pulse trains.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The input is a sequence of mark/space durations in microseconds, as captured by a
//! demodulating receiver (TSOP-style) through e.g. the ESP32-S3 RMT peripheral, a timer
//! input capture or a logic analyser. Capturing, inverting active-low receiver output and
//! converting hardware tick formats are adapter concerns outside this crate. The carrier
//! frequency is not observable in demodulated input and is never inferred.
//!
//! What the crate provides:
//!
//! - [`statistics`]: counts, min/max per level, total duration, glitches.
//! - [`cluster`] / [`Clusters`]: a bounded set of distinct timing classes per level, with a
//!   base-unit estimate ([`Clusters::estimate_unit`]).
//! - [`frames`]: segmentation of a train into frames separated by long spaces.
//! - [`Deglitch`]: an iterator adapter that removes short glitches and merges same-level pulses.
//! - [`nec`], [`rc5`], [`sirc`]: decoders for three publicly documented protocols, each
//!   reporting a [`TimingFit`] and typed [`DecodeError`]s.
//! - [`identify`]: tries all decoders, returns the best [`Match`] with a heuristic
//!   [`Confidence`], or [`Identification::Unknown`] with per-protocol rejection reasons.
//! - [`analyze`]: one-call summary of a whole capture.
//!
//! The crate never transmits, encodes or generates IR signals.
//!
//! ```rust,ignore
//! use embedded_sec_ir_timing_analysis::{analyze, frames, identify, AnalysisConfig, Level, PulseTrain};
//!
//! let durations: &[u32] = &[/* mark, space, mark, ... in µs */];
//! let train = PulseTrain::alternating(durations, Level::Mark);
//! let config = AnalysisConfig::default();
//! let summary = analyze::<8>(train, &config);
//! for frame in frames(train, config.frame_gap_us) {
//!     if let Some(sub) = train.frame(&frame) {
//!         let id = identify(sub, &config);
//!     }
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod analysis;
mod cluster;
mod error;
mod fit;
mod frames;
mod protocol;
mod pulse;
mod stats;
mod tolerance;

pub use analysis::{analyze, AnalysisConfig, TrainAnalysis};
pub use cluster::{cluster, Cluster, Clusters, UnitEstimate, MAX_UNIT_MULTIPLE};
pub use error::{DecodeError, Error};
pub use fit::{Confidence, Fitted, TimingFit};
pub use frames::{frames, Frame, Frames};
pub use protocol::{identify, nec, rc5, sirc, Decoded, Identification, Match, Protocol, Rejections};
pub use pulse::{Deglitch, Level, Pulse, PulseIter, PulseTrain};
pub use stats::{statistics, LevelStats, TrainStats};
pub use tolerance::Tolerance;
