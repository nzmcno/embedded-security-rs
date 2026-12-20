//! Error types.

use core::fmt;

/// Invalid [`crate::FollowPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PolicyError {
    /// `min_buckets` must be in `1..=MAX_TRACKED_BUCKETS`.
    MinBucketsOutOfRange {
        /// Rejected value.
        min_buckets: u8,
        /// Largest accepted value ([`crate::MAX_TRACKED_BUCKETS`]).
        max: u8,
    },
    /// `idle_expiry_s` must be non-zero.
    ZeroIdleExpiry,
    /// `counted_states` must include at least one state.
    NoCountedStates,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MinBucketsOutOfRange { min_buckets, max } => {
                write!(f, "min_buckets {min_buckets} outside 1..={max}")
            }
            Self::ZeroIdleExpiry => f.write_str("idle expiry must be non-zero"),
            Self::NoCountedStates => f.write_str("no counted separation states"),
        }
    }
}

impl core::error::Error for PolicyError {}

/// Error from [`crate::FollowDetector::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ObserveError {
    /// The detector has capacity 0.
    NoCapacity,
    /// The sighting is older than the newest sighting already accepted.
    /// Sightings must be fed in non-decreasing time order.
    TimeRegression {
        /// Newest accepted time (seconds).
        last_s: u64,
        /// Rejected time (seconds).
        got_s: u64,
    },
}

impl fmt::Display for ObserveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NoCapacity => f.write_str("detector has zero capacity"),
            Self::TimeRegression { last_s, got_s } => {
                write!(f, "sighting time {got_s} s is before last accepted {last_s} s")
            }
        }
    }
}

impl core::error::Error for ObserveError {}
