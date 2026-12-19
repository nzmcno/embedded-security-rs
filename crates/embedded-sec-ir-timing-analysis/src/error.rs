use core::fmt;

/// Configuration errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Tolerance percent above [`crate::Tolerance::MAX_PERCENT`].
    InvalidTolerance,
    /// Frame gap of zero, or a glitch threshold not below the frame gap.
    InvalidGap,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTolerance => f.write_str("tolerance percent out of range"),
            Self::InvalidGap => f.write_str("invalid frame gap or glitch threshold"),
        }
    }
}

impl core::error::Error for Error {}

/// Why a protocol decoder rejected a pulse sequence.
///
/// `index` values count pulses in the sequence the decoder saw (after any glitch merging
/// done by [`crate::Deglitch`]), starting at 0, including skipped leading spaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecodeError {
    /// No mark was present.
    Empty,
    /// The leader (start) pulses did not match the protocol.
    LeaderMismatch,
    /// A pulse had the wrong level (only possible with non-alternating input).
    UnexpectedLevel {
        /// Pulse index.
        index: u32,
    },
    /// A pulse duration matched none of the protocol's nominal durations.
    TimingMismatch {
        /// Pulse index.
        index: u32,
    },
    /// The sequence ended before the protocol's frame was complete. RC-5 also reports this
    /// when the final space is shorter than [`crate::rc5::MIN_TRAILING_GAP_US`].
    Truncated,
    /// More bits than the protocol allows.
    TooLong,
    /// Pulses followed a complete frame (other than one trailing space).
    TrailingPulses {
        /// Index of the first extra pulse.
        index: u32,
    },
    /// A bit count the protocol does not define (SIRC: 12, 15 or 20).
    UnsupportedBitCount {
        /// Bits received.
        bits: u8,
    },
    /// Two equal half bits in a bi-phase (Manchester) code.
    ManchesterViolation {
        /// Index of the first half bit of the offending bit.
        half_bit: u8,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("no mark in input"),
            Self::LeaderMismatch => f.write_str("leader does not match"),
            Self::UnexpectedLevel { index } => write!(f, "unexpected level at pulse {index}"),
            Self::TimingMismatch { index } => write!(f, "timing mismatch at pulse {index}"),
            Self::Truncated => f.write_str("frame truncated"),
            Self::TooLong => f.write_str("frame longer than protocol maximum"),
            Self::TrailingPulses { index } => write!(f, "extra pulses from index {index}"),
            Self::UnsupportedBitCount { bits } => write!(f, "unsupported bit count {bits}"),
            Self::ManchesterViolation { half_bit } => {
                write!(f, "bi-phase violation at half bit {half_bit}")
            }
        }
    }
}

impl core::error::Error for DecodeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_and_nonempty() {
        let all = [
            DecodeError::Empty,
            DecodeError::LeaderMismatch,
            DecodeError::UnexpectedLevel { index: 1 },
            DecodeError::TimingMismatch { index: 2 },
            DecodeError::Truncated,
            DecodeError::TooLong,
            DecodeError::TrailingPulses { index: 3 },
            DecodeError::UnsupportedBitCount { bits: 13 },
            DecodeError::ManchesterViolation { half_bit: 4 },
        ];
        for e in all {
            let s = e.to_string();
            assert!(!s.is_empty());
            assert!(s.chars().next().is_some_and(|c| !c.is_uppercase()));
        }
        assert_eq!(Error::InvalidTolerance.to_string(), "tolerance percent out of range");
        assert_eq!(Error::InvalidGap.to_string(), "invalid frame gap or glitch threshold");
    }
}
