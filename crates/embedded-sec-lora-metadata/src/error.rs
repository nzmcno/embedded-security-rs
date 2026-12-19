use core::fmt;

/// Errors returned by the parsers in this crate.
///
/// The [`Analyzer`](crate::Analyzer) turns every error into a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Input ended before a complete structure was read.
    Truncated,
    /// The message length does not match the fixed length of its message type
    /// (join-request, join-accept, rejoin-request).
    InvalidLength,
    /// MHDR Major is not LoRaWAN R1 (`0b00`); the layout is unknown.
    UnsupportedMajor,
    /// A MAC command identifier whose payload length is unknown; the rest of
    /// the FOpts field cannot be delimited.
    UnknownMacCommand(u8),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::InvalidLength => f.write_str("invalid length for the LoRaWAN message type"),
            Self::UnsupportedMajor => f.write_str("unsupported LoRaWAN major version"),
            Self::UnknownMacCommand(cid) => write!(f, "unknown MAC command identifier 0x{cid:02X}"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display() {
        assert_eq!(
            Error::UnknownMacCommand(0x0B).to_string(),
            "unknown MAC command identifier 0x0B"
        );
        for e in [Error::Truncated, Error::InvalidLength, Error::UnsupportedMajor] {
            assert!(!e.to_string().is_empty());
        }
    }
}
