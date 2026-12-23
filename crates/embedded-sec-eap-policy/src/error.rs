//! Parse errors.

use core::fmt;

/// Why a frame or packet, or a part of it, could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input ends before the header or before the length it announces.
    Truncated,
    /// The EAP length field is smaller than the header it includes.
    InvalidLength(u16),
    /// A Request or Response without a type.
    MissingType,
    /// An expanded type without complete vendor and type numbers.
    TruncatedExpandedType,
    /// A Success or Failure carries data (RFC 3748 section 4.2 forbids it).
    UnexpectedData,
    /// A Nak lists nothing, lists something that is not an authentication
    /// method, or ends within an entry.
    MalformedNak,
    /// The length fields of a TLS-based method do not fit the packet.
    MalformedTlsFraming,
    /// The attributes of EAP-SIM, EAP-AKA or EAP-AKA' do not fit the packet.
    MalformedAttribute,
    /// The identity message of EAP-pwd is too short.
    MalformedPwdIdentity,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::InvalidLength(length) => return write!(f, "invalid eap length {length}"),
            Self::Truncated => "input truncated",
            Self::MissingType => "request or response without a type",
            Self::TruncatedExpandedType => "expanded type truncated",
            Self::UnexpectedData => "success or failure with data",
            Self::MalformedNak => "malformed method list in a nak",
            Self::MalformedTlsFraming => "malformed framing of a tls-based method",
            Self::MalformedAttribute => "malformed sim or aka attribute",
            Self::MalformedPwdIdentity => "malformed eap-pwd identity message",
        };
        f.write_str(text)
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display() {
        assert_eq!(Error::InvalidLength(3).to_string(), "invalid eap length 3");
        assert_eq!(Error::Truncated.to_string(), "input truncated");
    }
}
