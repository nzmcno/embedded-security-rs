//! Decoding errors.

use core::fmt;

use crate::MAX_DATASET_LEN;

/// An element of an operational dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Element {
    /// Active timestamp, TLV type 14.
    ActiveTimestamp,
    /// Pending timestamp, TLV type 51.
    PendingTimestamp,
    /// Delay timer, TLV type 52.
    DelayTimer,
    /// Channel, TLV type 0.
    Channel,
    /// Channel mask, TLV type 53.
    ChannelMask,
    /// PAN ID, TLV type 1.
    PanId,
    /// Extended PAN ID, TLV type 2.
    ExtendedPanId,
    /// Network name, TLV type 3.
    NetworkName,
    /// Mesh-local prefix, TLV type 7.
    MeshLocalPrefix,
    /// Network key, TLV type 5.
    NetworkKey,
    /// PSKc, TLV type 4.
    Pskc,
    /// Security policy, TLV type 12.
    SecurityPolicy,
}

impl fmt::Display for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ActiveTimestamp => "active timestamp",
            Self::PendingTimestamp => "pending timestamp",
            Self::DelayTimer => "delay timer",
            Self::Channel => "channel",
            Self::ChannelMask => "channel mask",
            Self::PanId => "PAN ID",
            Self::ExtendedPanId => "extended PAN ID",
            Self::NetworkName => "network name",
            Self::MeshLocalPrefix => "mesh-local prefix",
            Self::NetworkKey => "network key",
            Self::Pskc => "PSKc",
            Self::SecurityPolicy => "security policy",
        })
    }
}

/// Reasons why a dataset could not be decoded.
///
/// Variants carry offsets and element names only, never a byte or digit of the
/// input. Even a wrong length or a repeated TLV type is left out: when the
/// structure is damaged, that byte may belong to a secret. An offset is a sum of
/// length bytes, so in a damaged dataset it can depend on a byte of a secret.
///
/// `offset` counts bytes of the dataset and points to the type byte of the TLV
/// concerned. `position` counts bytes of the hexadecimal text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input is empty.
    Empty,
    /// The dataset is longer than [`MAX_DATASET_LEN`].
    TooLong,
    /// The input ends inside a TLV.
    Truncated {
        /// Offset of the incomplete TLV.
        offset: usize,
    },
    /// The value of an element does not have the expected length.
    ///
    /// Also returned for values that are too long. Except for the network name,
    /// OpenThread accepts those and ignores the additional bytes.
    WrongLength {
        /// The element concerned.
        element: Element,
        /// Offset of its TLV.
        offset: usize,
    },
    /// A TLV type occurs a second time. Readers disagree on which one counts.
    DuplicateTlv {
        /// Offset of the second TLV.
        offset: usize,
    },
    /// The entries of the channel mask do not add up to its length, there are
    /// none, or the entry for channel page 0 does not have 4 bytes.
    MalformedChannelMask {
        /// Offset of the channel mask TLV.
        offset: usize,
    },
    /// The text contains something other than hexadecimal digits.
    InvalidHexDigit {
        /// Offset of the first such byte in the text.
        position: usize,
    },
    /// The text has an odd number of hexadecimal digits.
    OddHexLength,
}

impl Error {
    /// Returns the stable identifier of this error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Empty => "TDA-E-EMPTY",
            Self::TooLong => "TDA-E-TOO-LONG",
            Self::Truncated { .. } => "TDA-E-TRUNCATED",
            Self::WrongLength { .. } => "TDA-E-LENGTH",
            Self::DuplicateTlv { .. } => "TDA-E-DUPLICATE",
            Self::MalformedChannelMask { .. } => "TDA-E-CHANNEL-MASK",
            Self::InvalidHexDigit { .. } => "TDA-E-HEX-DIGIT",
            Self::OddHexLength => "TDA-E-HEX-LENGTH",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("dataset is empty"),
            Self::TooLong => write!(f, "dataset exceeds {MAX_DATASET_LEN} bytes"),
            Self::Truncated { offset } => write!(f, "TLV at offset {offset} is truncated"),
            Self::WrongLength { element, offset } => {
                write!(f, "{element} at offset {offset} has a wrong length")
            }
            Self::DuplicateTlv { offset } => {
                write!(f, "TLV at offset {offset} repeats an earlier type")
            }
            Self::MalformedChannelMask { offset } => {
                write!(f, "channel mask at offset {offset} is malformed")
            }
            Self::InvalidHexDigit { position } => {
                write!(f, "text offset {position} is not a hexadecimal digit")
            }
            Self::OddHexLength => f.write_str("text has an odd number of hexadecimal digits"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_names_element_and_offset() {
        let error = Error::WrongLength {
            element: Element::NetworkKey,
            offset: 12,
        };
        assert_eq!(error.to_string(), "network key at offset 12 has a wrong length");
    }

    #[test]
    fn code_ignores_the_offset() {
        assert_eq!(
            Error::Truncated { offset: 3 }.code(),
            Error::Truncated { offset: 8 }.code()
        );
    }
}
