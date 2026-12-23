//! Parse errors.

use core::fmt;

/// Error of [`parse_pdu`](crate::parse_pdu) and of the beacon parsers.
///
/// Carries only the first octet and lengths. The first octet is the type if
/// the input is cut correctly; otherwise it can be any octet of the PDU.
/// Lengths of provisioning PDUs include the type octet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input is empty.
    Empty,
    /// The two upper bits of the first octet are not zero. Mesh Protocol
    /// v1.1 section 5.4.1 prohibits that.
    PaddingBits {
        /// First octet as received.
        first_octet: u8,
    },
    /// The PDU is shorter than its type requires.
    Truncated {
        /// PDU type.
        pdu_type: u8,
        /// Shortest valid length.
        minimum: usize,
        /// Supplied length.
        actual: usize,
    },
    /// The PDU is longer than its type allows.
    TrailingData {
        /// PDU type.
        pdu_type: u8,
        /// Longest valid length.
        maximum: usize,
        /// Supplied length.
        actual: usize,
    },
    /// The length is between the valid ones: a Confirmation or Random of
    /// neither 16 nor 32 octets, or a Records List with half a record ID.
    InvalidLength {
        /// PDU type.
        pdu_type: u8,
        /// Supplied length.
        actual: usize,
    },
    /// A Mesh beacon, but not the unprovisioned device beacon (type 0x00).
    NotUnprovisionedBeacon {
        /// Beacon type octet.
        beacon_type: u8,
    },
    /// The beacon or service data does not have a valid length.
    BeaconLength {
        /// Supplied length.
        actual: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty input"),
            Self::PaddingBits { first_octet } => write!(
                f,
                "first octet 0x{first_octet:02X} has non-zero padding bits"
            ),
            Self::Truncated {
                pdu_type,
                minimum,
                actual,
            } => write!(
                f,
                "provisioning PDU type 0x{pdu_type:02X} truncated: {actual} octets, at least {minimum} needed"
            ),
            Self::TrailingData {
                pdu_type,
                maximum,
                actual,
            } => write!(
                f,
                "provisioning PDU type 0x{pdu_type:02X} too long: {actual} octets, at most {maximum} allowed"
            ),
            Self::InvalidLength { pdu_type, actual } => write!(
                f,
                "provisioning PDU type 0x{pdu_type:02X} has invalid length {actual}"
            ),
            Self::NotUnprovisionedBeacon { beacon_type } => write!(
                f,
                "mesh beacon type 0x{beacon_type:02X} is not an unprovisioned device beacon"
            ),
            Self::BeaconLength { actual } => {
                write!(f, "invalid unprovisioned device beacon length {actual}")
            }
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_names_type_and_lengths() {
        assert_eq!(Error::Empty.to_string(), "empty input");
        assert_eq!(
            Error::PaddingBits { first_octet: 0x43 }.to_string(),
            "first octet 0x43 has non-zero padding bits"
        );
        assert_eq!(
            Error::Truncated {
                pdu_type: 1,
                minimum: 12,
                actual: 3
            }
            .to_string(),
            "provisioning PDU type 0x01 truncated: 3 octets, at least 12 needed"
        );
        assert_eq!(
            Error::TrailingData {
                pdu_type: 2,
                maximum: 6,
                actual: 7
            }
            .to_string(),
            "provisioning PDU type 0x02 too long: 7 octets, at most 6 allowed"
        );
        assert_eq!(
            Error::InvalidLength {
                pdu_type: 5,
                actual: 20
            }
            .to_string(),
            "provisioning PDU type 0x05 has invalid length 20"
        );
        assert_eq!(
            Error::NotUnprovisionedBeacon { beacon_type: 1 }.to_string(),
            "mesh beacon type 0x01 is not an unprovisioned device beacon"
        );
        assert_eq!(
            Error::BeaconLength { actual: 20 }.to_string(),
            "invalid unprovisioned device beacon length 20"
        );
    }
}
