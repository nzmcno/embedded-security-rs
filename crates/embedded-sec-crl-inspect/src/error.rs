use core::fmt;

/// Structural errors returned while decoding a DER-encoded CRL.
///
/// Policy problems (stale CRL, duplicate serials, ...) are not errors; they
/// are reported as findings by [`crate::assess()`]. Every variant is a plain
/// value, so the error can be copied, compared and stored freely.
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
    /// CRLs only need single-octet tags.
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
    /// An INTEGER had no content octets.
    InvalidInteger,
    /// A BOOLEAN did not have exactly one content octet.
    InvalidBoolean,
    /// A BIT STRING was empty, declared more than seven unused bits, or was a
    /// signature value that is not a whole number of octets.
    InvalidBitString,
    /// A UTCTime/GeneralizedTime value did not follow the RFC 5280 profile.
    InvalidTime,
    /// The CRL version INTEGER was negative or larger than 255.
    InvalidVersion,
    /// The value of an extension this crate decodes (CRL Number, Delta CRL
    /// Indicator, Issuing Distribution Point, Authority Key Identifier,
    /// reasonCode, invalidityDate, certificateIssuer) was malformed, whatever
    /// the underlying encoding error was.
    InvalidExtension,
    /// An extension this crate recognises appeared twice in one Extensions
    /// block. Repeated unrecognised extensions are not detected.
    DuplicateExtension,
    /// An explicit work limit was exceeded: [`crate::MAX_EXTENSIONS`],
    /// [`crate::MAX_NAME_ATTRIBUTES`] or [`crate::MAX_GENERAL_NAMES`].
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
            Self::InvalidInteger => f.write_str("empty integer"),
            Self::InvalidBoolean => f.write_str("invalid boolean encoding"),
            Self::InvalidBitString => f.write_str("invalid bit string encoding"),
            Self::InvalidTime => f.write_str("invalid crl time"),
            Self::InvalidVersion => f.write_str("invalid crl version"),
            Self::InvalidExtension => f.write_str("malformed crl extension value"),
            Self::DuplicateExtension => f.write_str("duplicate crl extension"),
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
            Error::InvalidExtension,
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
