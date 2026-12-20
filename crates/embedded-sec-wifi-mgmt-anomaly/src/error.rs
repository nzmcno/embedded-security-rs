//! Error types.

use core::fmt;

/// The frame field that was being read when input ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// Frame Control (octets 0–1).
    FrameControl,
    /// Duration/ID (octets 2–3).
    Duration,
    /// Address 1 (octets 4–9).
    Address1,
    /// Address 2 (octets 10–15).
    Address2,
    /// Address 3 (octets 16–21).
    Address3,
    /// Sequence Control (octets 22–23).
    SequenceControl,
    /// HT Control (octets 24–27, only when +HTC/Order is set).
    HtControl,
    /// FCS (the 4 trailing octets stripped by `parse_with_fcs`).
    Fcs,
    /// Reason Code of a Deauthentication / Disassociation body.
    ReasonCode,
    /// Timestamp (TSF) of a Beacon / Probe Response body.
    Timestamp,
    /// Beacon Interval of a Beacon / Probe Response body.
    BeaconInterval,
    /// Capability Information of a Beacon / Probe Response body.
    CapabilityInfo,
}

impl Field {
    const fn name(self) -> &'static str {
        match self {
            Self::FrameControl => "frame control",
            Self::Duration => "duration",
            Self::Address1 => "address 1",
            Self::Address2 => "address 2",
            Self::Address3 => "address 3",
            Self::SequenceControl => "sequence control",
            Self::HtControl => "ht control",
            Self::Fcs => "fcs",
            Self::ReasonCode => "reason code",
            Self::Timestamp => "timestamp",
            Self::BeaconInterval => "beacon interval",
            Self::CapabilityInfo => "capability information",
        }
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Errors returned when a supplied frame cannot be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParseError {
    /// Input ended inside `field`.
    Truncated {
        /// Field being read.
        field: Field,
    },
    /// Frame Control protocol version was not 0 (the only version whose
    /// management header layout this crate implements).
    UnsupportedProtocolVersion(u8),
    /// Frame Control type was not 0 (management).
    NotManagement {
        /// The 2-bit frame type that was found (1 control, 2 data, 3 extension).
        frame_type: u8,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { field } => write!(f, "frame truncated in {field}"),
            Self::UnsupportedProtocolVersion(v) => {
                write!(f, "unsupported 802.11 protocol version {v}")
            }
            Self::NotManagement { frame_type } => {
                write!(f, "not a management frame (type {frame_type})")
            }
        }
    }
}

impl core::error::Error for ParseError {}

/// Errors returned when a [`crate::DetectorConfig`] does not fit the detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConfigError {
    /// `flood_window_ms` was 0.
    ZeroWindow,
    /// A flood threshold was 0.
    ZeroThreshold,
    /// A flood threshold exceeded the per-key history capacity `W`.
    ThresholdExceedsCapacity {
        /// Configured threshold.
        threshold: u16,
        /// History capacity `W` of the detector type.
        capacity: usize,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroWindow => f.write_str("flood window must be non-zero"),
            Self::ZeroThreshold => f.write_str("flood threshold must be non-zero"),
            Self::ThresholdExceedsCapacity {
                threshold,
                capacity,
            } => write!(
                f,
                "flood threshold {threshold} exceeds history capacity {capacity}"
            ),
        }
    }
}

impl core::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_messages() {
        assert_eq!(
            ParseError::Truncated {
                field: Field::Address2
            }
            .to_string(),
            "frame truncated in address 2"
        );
        assert_eq!(
            ParseError::UnsupportedProtocolVersion(1).to_string(),
            "unsupported 802.11 protocol version 1"
        );
        assert_eq!(
            ParseError::NotManagement { frame_type: 2 }.to_string(),
            "not a management frame (type 2)"
        );
        assert_eq!(
            ConfigError::ZeroWindow.to_string(),
            "flood window must be non-zero"
        );
        assert_eq!(
            ConfigError::ZeroThreshold.to_string(),
            "flood threshold must be non-zero"
        );
        assert_eq!(
            ConfigError::ThresholdExceedsCapacity {
                threshold: 20,
                capacity: 16
            }
            .to_string(),
            "flood threshold 20 exceeds history capacity 16"
        );
    }

    #[test]
    fn every_field_has_a_name() {
        let fields = [
            Field::FrameControl,
            Field::Duration,
            Field::Address1,
            Field::Address2,
            Field::Address3,
            Field::SequenceControl,
            Field::HtControl,
            Field::Fcs,
            Field::ReasonCode,
            Field::Timestamp,
            Field::BeaconInterval,
            Field::CapabilityInfo,
        ];
        for field in fields {
            assert!(!field.to_string().is_empty());
        }
    }

    #[test]
    fn errors_implement_core_error() {
        fn assert_error<E: core::error::Error>(_: &E) {}
        assert_error(&ParseError::UnsupportedProtocolVersion(2));
        assert_error(&ConfigError::ZeroWindow);
    }
}
