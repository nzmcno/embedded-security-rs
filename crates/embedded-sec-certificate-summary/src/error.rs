use core::fmt;

/// Errors returned while summarising a DER-encoded certificate.
///
/// Every variant is a plain value (no payload borrowed from the input), so the
/// error can be copied, compared and stored freely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Input ended before a complete DER element was read.
    Truncated,
    /// The indefinite length form (`0x80`) was used; DER forbids it (X.690 §10.1).
    IndefiniteLength,
    /// A length was not encoded in the minimum number of octets (X.690 §10.1).
    NonMinimalLength,
    /// A long-form length used more than four length octets or the reserved
    /// value `0xFF`.
    LengthTooLarge,
    /// A high-tag-number identifier (`tag & 0x1F == 0x1F`) was found; RFC 5280
    /// certificates only need single-octet tags.
    UnsupportedTag,
    /// A different tag than the one required by RFC 5280 was found.
    UnexpectedTag {
        /// Tag required at this position.
        expected: u8,
        /// Tag actually present.
        found: u8,
    },
    /// Bytes remained after a structure that must be complete.
    TrailingData,
    /// An INTEGER was empty, negative where a non-negative value is required,
    /// or too large for the field it populates.
    InvalidInteger,
    /// A BOOLEAN did not have exactly one content octet.
    InvalidBoolean,
    /// A BIT STRING was empty or declared more than seven unused bits.
    InvalidBitString,
    /// A UTCTime/GeneralizedTime value did not follow the RFC 5280 profile.
    InvalidTime,
    /// The certificate version INTEGER was outside `0..=255`.
    InvalidVersion,
    /// One of the extensions this crate decodes appeared more than once
    /// (RFC 5280 §4.2 forbids duplicates).
    DuplicateExtension,
    /// An explicit work limit (extensions, name attributes, SAN entries) was
    /// exceeded.
    LimitExceeded,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("der input truncated"),
            Self::IndefiniteLength => f.write_str("indefinite length is not allowed in der"),
            Self::NonMinimalLength => f.write_str("length is not minimally encoded"),
            Self::LengthTooLarge => f.write_str("length field too large"),
            Self::UnsupportedTag => f.write_str("high-tag-number form is not supported"),
            Self::UnexpectedTag { expected, found } => {
                write!(f, "unexpected tag 0x{found:02x}, expected 0x{expected:02x}")
            }
            Self::TrailingData => f.write_str("trailing data after der structure"),
            Self::InvalidInteger => f.write_str("invalid or out-of-range integer"),
            Self::InvalidBoolean => f.write_str("invalid boolean encoding"),
            Self::InvalidBitString => f.write_str("invalid bit string encoding"),
            Self::InvalidTime => f.write_str("invalid certificate time"),
            Self::InvalidVersion => f.write_str("invalid certificate version"),
            Self::DuplicateExtension => f.write_str("duplicate certificate extension"),
            Self::LimitExceeded => f.write_str("parser work limit exceeded"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_and_nonempty() {
        let all = [
            Error::Truncated,
            Error::IndefiniteLength,
            Error::NonMinimalLength,
            Error::LengthTooLarge,
            Error::UnsupportedTag,
            Error::UnexpectedTag { expected: 0x30, found: 0x31 },
            Error::TrailingData,
            Error::InvalidInteger,
            Error::InvalidBoolean,
            Error::InvalidBitString,
            Error::InvalidTime,
            Error::InvalidVersion,
            Error::DuplicateExtension,
            Error::LimitExceeded,
        ];
        for e in all {
            let s = e.to_string();
            assert!(!s.is_empty());
            assert_eq!(s, s.to_lowercase());
        }
        assert_eq!(
            Error::UnexpectedTag { expected: 0x30, found: 0x31 }.to_string(),
            "unexpected tag 0x31, expected 0x30"
        );
    }
}
