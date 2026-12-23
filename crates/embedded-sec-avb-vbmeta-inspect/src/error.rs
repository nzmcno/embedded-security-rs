//! Reasons why nothing was judged.

use core::fmt;

/// A field of the header that states an offset and a size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// Hash, in the authentication block.
    Hash,
    /// Signature, in the authentication block.
    Signature,
    /// Public key, in the auxiliary block.
    PublicKey,
    /// Public key metadata, in the auxiliary block.
    PublicKeyMetadata,
    /// Descriptors, in the auxiliary block.
    Descriptors,
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Hash => "hash",
            Self::Signature => "signature",
            Self::PublicKey => "public key",
            Self::PublicKeyMetadata => "public key metadata",
            Self::Descriptors => "descriptors",
        })
    }
}

/// The input could not be read. **Nothing was judged**, so this is never a clean result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input ends before the structure does.
    InputTooShort {
        /// Bytes needed, as far as the sizes were followed.
        needed: u64,
        /// Bytes supplied.
        actual: u64,
    },
    /// No vbmeta structure at this place: the magic `AVB0` is missing.
    NoVbmeta,
    /// No vbmeta structure: the place holds only 0x00 or only 0xFF.
    Erased,
    /// No footer: the magic `AVBf` is missing. Only [`crate::parse_footer`] returns this.
    NoFooter,
    /// The footer has an unsupported major version.
    FooterVersion {
        /// Stated major version.
        major: u32,
    },
    /// The footer states a vbmeta of more than 64 KiB. libavb then ignores the footer.
    FooterVbmetaTooLarge {
        /// Stated size.
        size: u64,
    },
    /// The footer states a vbmeta that is not inside the partition and in front of the footer.
    FooterRange,
    /// The header requires a major version of libavb other than 1.
    UnsupportedVersion {
        /// Stated major version.
        major: u32,
    },
    /// The block sizes do not fit into 64 bits.
    SizeOverflow,
    /// A field is not inside its block. For the descriptors this means that the signature would
    /// not cover them.
    FieldOutsideBlock(Field),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooShort { needed, actual } => {
                write!(f, "input too short: {needed} bytes needed, {actual} supplied")
            }
            Self::NoVbmeta => f.write_str("no vbmeta structure found"),
            Self::Erased => f.write_str("no vbmeta structure found, the area is erased"),
            Self::NoFooter => f.write_str("no AVB footer found"),
            Self::FooterVersion { major } => {
                write!(f, "unsupported footer version {major}")
            }
            Self::FooterVbmetaTooLarge { size } => {
                write!(f, "footer states a vbmeta of {size} bytes, more than 64 KiB")
            }
            Self::FooterRange => {
                f.write_str("footer states a vbmeta outside the partition")
            }
            Self::UnsupportedVersion { major } => {
                write!(f, "unsupported major version {major} of libavb required")
            }
            Self::SizeOverflow => f.write_str("block sizes overflow"),
            Self::FieldOutsideBlock(field) => write!(f, "field outside its block: {field}"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn messages_name_the_reason() {
        assert_eq!(
            Error::InputTooShort { needed: 256, actual: 3 }.to_string(),
            "input too short: 256 bytes needed, 3 supplied"
        );
        assert_eq!(
            Error::FieldOutsideBlock(Field::Descriptors).to_string(),
            "field outside its block: descriptors"
        );
    }
}
