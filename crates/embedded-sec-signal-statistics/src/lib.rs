//! `embedded-sec-signal-statistics`: bounded, allocation-free streaming
//! statistics over caller-supplied integer samples, e.g. RSSI readings, ADC
//! conversions or timing jitter between caller-timestamped events.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # Components
//!
//! | Type | Purpose | State |
//! |---|---|---|
//! | [`RunningStats`] | count, min, max, peak-to-peak, mean, variance, std dev, RMS | ~64 B |
//! | [`LevelCrossings`] | zero / level crossing counter | ~24 B |
//! | [`HysteresisDetector`] | rising/falling threshold events with hysteresis | ~40 B |
//! | [`MovingAverage<N>`] | simple moving average over the last `N` samples | `8N` + ~32 B |
//! | [`Ema`] | exponential moving average, Q16 alpha | ~24 B |
//! | [`EdgeHistogram`] | histogram with caller-supplied edges and counts | borrowed |
//! | [`WindowPercentile<N>`] | exact nearest-rank percentile over the last `N` samples | `16N` + ~32 B |
//!
//! Samples are any [`Sample`] type (`i8`, `i16`, `i32`, `u8`, `u16`, `u32`);
//! they are converted to `i64` exactly. Fractional results use Q16.16 fixed
//! point (`value / 65536`), rounded toward negative infinity. No floating point.
//!
//! # Example
//!
//! ```rust,ignore
//! use embedded_sec_signal_statistics::RunningStats;
//!
//! let mut s = RunningStats::new();
//! s.push_slice(&[2i16, 4, 4, 4, 5, 5, 7, 9]);
//! assert_eq!(s.mean_q16(), Ok(5 << 16));
//! assert_eq!(s.std_dev_q16(), Ok(2 << 16));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod crossings;
mod error;
mod histogram;
mod math;
mod moving;
mod percentile;
mod ring;
mod running;
mod sample;

pub use crossings::{CrossingEvent, Edge, HysteresisDetector, HysteresisState, LevelCrossings};
pub use error::Error;
pub use histogram::EdgeHistogram;
pub use math::{isqrt_u128, FRAC_BITS, ONE_Q16};
pub use moving::{Ema, MovingAverage};
pub use percentile::WindowPercentile;
pub use running::RunningStats;
pub use sample::Sample;
