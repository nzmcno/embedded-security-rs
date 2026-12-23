//! Error type of the frame parser.

use core::fmt;

/// The field that was being read when the input ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// Frame Check Sequence announced by the caller ([`crate::Fcs::Present`]).
    Fcs,
    /// Frame Control.
    FrameControl,
    /// Duration.
    Duration,
    /// Address 1 (receiver).
    Address1,
    /// Address 2 (sender).
    Address2,
    /// Address 3.
    Address3,
    /// Sequence Control.
    SequenceControl,
    /// HT Control (present if the +HTC/Order bit is set).
    HtControl,
    /// Category octet of the action frame.
    Category,
    /// Organization identifier after category 127.
    OrganizationId,
    /// The four octets that ESP-NOW calls random value.
    RandomValue,
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Fcs => "fcs",
            Self::FrameControl => "frame control",
            Self::Duration => "duration",
            Self::Address1 => "address 1",
            Self::Address2 => "address 2",
            Self::Address3 => "address 3",
            Self::SequenceControl => "sequence control",
            Self::HtControl => "ht control",
            Self::Category => "category",
            Self::OrganizationId => "organization identifier",
            Self::RandomValue => "random value",
        })
    }
}

/// Why a supplied frame could not be classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FrameError {
    /// The input ended inside a field that is needed to classify the frame.
    Truncated {
        /// The field that was cut off or is missing.
        field: Field,
    },
    /// The 802.11 protocol version is not 0.
    UnsupportedProtocolVersion(u8),
    /// Not an action frame. An input that still starts with a radiotap header
    /// often ends up here as type 0, subtype 0.
    NotAction {
        /// Frame type (0 management, 1 control, 2 data, 3 extension).
        frame_type: u8,
        /// Frame subtype.
        subtype: u8,
    },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { field } => write!(f, "frame truncated in {field}"),
            Self::UnsupportedProtocolVersion(version) => {
                write!(f, "unsupported 802.11 protocol version {version}")
            }
            Self::NotAction {
                frame_type,
                subtype,
            } => write!(f, "not an action frame (type {frame_type}, subtype {subtype})"),
        }
    }
}

impl core::error::Error for FrameError {}

#[cfg(test)]
mod tests {
    use super::{Field, FrameError};
    use std::string::ToString;

    #[test]
    fn display_names_the_problem() {
        let truncated = FrameError::Truncated {
            field: Field::RandomValue,
        };
        assert_eq!(truncated.to_string(), "frame truncated in random value");
        assert_eq!(
            FrameError::UnsupportedProtocolVersion(2).to_string(),
            "unsupported 802.11 protocol version 2"
        );
        let other = FrameError::NotAction {
            frame_type: 2,
            subtype: 8,
        };
        assert_eq!(other.to_string(), "not an action frame (type 2, subtype 8)");
    }
}
