//! Error type for the DHCP message reader.

use core::fmt;

/// Errors returned while reading a DHCPv4 message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The message is longer than [`Limits::max_message_len`](crate::Limits).
    TooLong,
    /// The fixed 236-octet header or the 4-octet magic cookie is incomplete.
    Truncated,
    /// The four octets after the fixed header are not 99.130.83.99
    /// (RFC 2131 §3). Plain BOOTP vendor areas are not supported.
    BadMagicCookie,
    /// An option's length octet or data runs past the end of its field.
    OptionTruncated,
    /// More options than [`Limits::max_options`](crate::Limits).
    TooManyOptions,
    /// An option's length is invalid for its code (RFC 2132).
    InvalidOptionLength,
    /// Option overload (52) carries a value other than 1, 2 or 3
    /// (RFC 2132 §9.3).
    InvalidOverload,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::TooLong => "message exceeds configured maximum length",
            Self::Truncated => "fixed header or magic cookie truncated",
            Self::BadMagicCookie => "magic cookie is not 99.130.83.99",
            Self::OptionTruncated => "option runs past the end of its field",
            Self::TooManyOptions => "too many options",
            Self::InvalidOptionLength => "option length invalid for its code",
            Self::InvalidOverload => "option overload value is not 1, 2 or 3",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_and_nonempty() {
        for e in [
            Error::TooLong,
            Error::Truncated,
            Error::BadMagicCookie,
            Error::OptionTruncated,
            Error::TooManyOptions,
            Error::InvalidOptionLength,
            Error::InvalidOverload,
        ] {
            let s = e.to_string();
            assert!(s.chars().next().is_some_and(|c| c.is_ascii_lowercase()));
        }
    }
}
