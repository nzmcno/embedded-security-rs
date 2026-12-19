//! `embedded-sec-wifi-channel-metrics`: bounded, allocation-free Wi-Fi
//! channel and RSSI summaries computed from caller-supplied observations.
//!
//! A receive-only survey (for example on an ESP32-S3, whose radio is 2.4 GHz
//! only) feeds [`Observation`]s — validated channel, RSSI, optional noise
//! floor and a caller-supplied timestamp — into a fixed-capacity
//! [`ChannelMetrics<N, B>`] table. Per channel it keeps integer streaming
//! statistics ([`LevelStats`]: count, min, max, mean, variance, standard
//! deviation in fixed point), an RSSI [`Histogram`] with caller-defined
//! [`HistogramEdges`], and a sliding-window observation count. A documented
//! heuristic ([`overlap`]) scores 2.4 GHz overlap/congestion, and
//! [`ChannelMetrics::busiest`] / [`ChannelMetrics::quietest`] rank candidate
//! channels by an explicit [`RankKey`] with deterministic tie-breaking.
//!
//! The crate performs no radio control, reads no clock and never allocates.
//! It is intended for authorized site surveys and defensive diagnostics.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_wifi_channel_metrics::{
//!     Band, Channel, ChannelMetrics, HistogramEdges, Observation, RankKey,
//! };
//!
//! let edges = HistogramEdges::new([-90, -80, -70, -60])?;
//! let mut metrics: ChannelMetrics<14, 4> = ChannelMetrics::new(edges, 8_000)?;
//! let ch6 = Channel::new(Band::Ghz2_4, 6)?;
//! metrics.record(&Observation::new(ch6, -48, 1_000)?.with_noise_floor(-95)?)?;
//! let quiet = metrics.quietest(Band::Ghz2_4.channels(), RankKey::Congestion, 2_000);
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod channel;
mod error;
mod histogram;
mod observation;
pub mod overlap;
mod stats;
mod tracker;
mod window;

pub use channel::{Band, BandChannels, Channel};
pub use error::Error;
pub use histogram::{Histogram, HistogramEdges};
pub use observation::{Observation, RSSI_MAX_DBM, RSSI_MIN_DBM};
pub use overlap::overlap_weight_permille;
pub use stats::LevelStats;
pub use tracker::{ChannelEntry, ChannelMetrics, ChannelScore, RankKey, MAX_CANDIDATES};
pub use window::WINDOW_BUCKETS;
