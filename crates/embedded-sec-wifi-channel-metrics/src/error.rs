use core::fmt;

use crate::channel::Band;

/// Errors returned by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The channel number is not a valid 20 MHz channel in the given band.
    InvalidChannel {
        /// Band the channel number was interpreted in.
        band: Band,
        /// Rejected channel number.
        number: u8,
    },
    /// The RSSI value is outside `RSSI_MIN_DBM..=RSSI_MAX_DBM`.
    RssiOutOfRange(i8),
    /// The noise floor value is outside `RSSI_MIN_DBM..=RSSI_MAX_DBM`.
    NoiseFloorOutOfRange(i8),
    /// Histogram lower bounds are empty or not strictly increasing.
    InvalidHistogramEdges,
    /// The sliding window length is zero.
    InvalidWindow,
    /// A new channel was observed but every tracking slot is in use.
    CapacityExhausted,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidChannel { band, number } => {
                write!(f, "invalid channel {number} in band {band}")
            }
            Self::RssiOutOfRange(v) => write!(f, "rssi {v} dBm out of range"),
            Self::NoiseFloorOutOfRange(v) => write!(f, "noise floor {v} dBm out of range"),
            Self::InvalidHistogramEdges => {
                f.write_str("histogram edges empty or not strictly increasing")
            }
            Self::InvalidWindow => f.write_str("window length must be non-zero"),
            Self::CapacityExhausted => f.write_str("channel table capacity exhausted"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_and_informative() {
        let e = Error::InvalidChannel {
            band: Band::Ghz2_4,
            number: 15,
        };
        assert_eq!(e.to_string(), "invalid channel 15 in band 2.4 GHz");
        assert_eq!(
            Error::RssiOutOfRange(5).to_string(),
            "rssi 5 dBm out of range"
        );
        assert_eq!(
            Error::CapacityExhausted.to_string(),
            "channel table capacity exhausted"
        );
    }
}
