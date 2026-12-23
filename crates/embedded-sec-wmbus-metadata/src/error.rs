use core::fmt;

/// Why something could not be read or stored.
///
/// [`analyze`](crate::analyze) turns these into findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input is empty.
    Empty,
    /// The length byte has a value that is impossible for the stated framing.
    LengthField(u8),
    /// The input is shorter than the length byte says.
    Truncated {
        /// Bytes that the frame should have.
        needed: usize,
        /// Bytes that are there.
        present: usize,
    },
    /// The CRC of a block is wrong. Blocks count from 0.
    CrcMismatch {
        /// Number of the block.
        block: u8,
    },
    /// The caller stated that the CRCs were removed, but they are there.
    FramingContradicted,
    /// The frame ends inside a header.
    HeaderTruncated,
    /// The fields of the authentication layer do not fit into its length.
    AuthenticationLayer,
    /// The tracker has no free entry.
    TrackerFull,
    /// The HMAC implementation rejected the key (feature `pseudonymize`).
    KeyRejected,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty input"),
            Self::LengthField(value) => {
                write!(f, "length byte {value} is impossible for this framing")
            }
            Self::Truncated { needed, present } => {
                write!(f, "frame needs {needed} bytes, only {present} present")
            }
            Self::CrcMismatch { block } => write!(f, "wrong CRC in block {block}"),
            Self::FramingContradicted => {
                f.write_str("frame stated without CRCs, but valid CRCs are present")
            }
            Self::HeaderTruncated => f.write_str("frame ends inside a header"),
            Self::AuthenticationLayer => {
                f.write_str("authentication layer does not fit into its length")
            }
            Self::TrackerFull => f.write_str("tracker is full"),
            Self::KeyRejected => f.write_str("HMAC key rejected"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_is_never_empty() {
        for error in [
            Error::Empty,
            Error::LengthField(3),
            Error::Truncated { needed: 20, present: 4 },
            Error::CrcMismatch { block: 1 },
            Error::FramingContradicted,
            Error::HeaderTruncated,
            Error::AuthenticationLayer,
            Error::TrackerFull,
            Error::KeyRejected,
        ] {
            assert!(!error.to_string().is_empty());
        }
        assert_eq!(
            Error::Truncated { needed: 20, present: 4 }.to_string(),
            "frame needs 20 bytes, only 4 present"
        );
    }
}
