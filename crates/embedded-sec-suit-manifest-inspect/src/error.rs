//! Reasons why an input could not be described.

use core::fmt;

use crate::names::Section;

/// Part of the input an [`Error`] refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Part {
    /// The envelope map.
    Envelope,
    /// The authentication wrapper.
    Authentication,
    /// One COSE block in the authentication wrapper.
    AuthenticationBlock,
    /// The manifest map.
    Manifest,
    /// The common part of the manifest.
    Common,
    /// A command sequence, the text map or CoSWID.
    Section(Section),
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Envelope => f.write_str("envelope"),
            Self::Authentication => f.write_str("authentication wrapper"),
            Self::AuthenticationBlock => f.write_str("authentication block"),
            Self::Manifest => f.write_str("manifest"),
            Self::Common => f.write_str("common"),
            Self::Section(section) => write!(f, "{section}"),
        }
    }
}

/// Why the inspection stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The data ends inside an item, or there is none.
    Truncated,
    /// Not well-formed CBOR: reserved length code, misplaced break, a map
    /// without a value for its last key, or an invalid simple value.
    Malformed,
    /// A byte or text string in chunks (indefinite length). It has no single
    /// encoding a digest could cover.
    ChunkedString,
    /// A text string is not UTF-8.
    InvalidUtf8,
    /// An item has another type than the format requires.
    UnexpectedType {
        /// What was expected.
        expected: &'static str,
    },
    /// The outermost tag is not 107 (SUIT envelope).
    UnexpectedTag(u64),
    /// The input is a manifest without envelope (tag 1070). It has no
    /// authentication wrapper to look at.
    BareManifest,
    /// The manifest version is not 1. The rest was not read.
    UnsupportedVersion(u64),
    /// A command sequence ends after a command code, without its argument.
    MissingArgument,
    /// CBOR items nested deeper than [`crate::MAX_CBOR_DEPTH`].
    CborDepthLimit,
    /// Command sequences nested deeper than [`crate::MAX_SEQUENCE_DEPTH`].
    SequenceDepthLimit,
    /// A map has more than [`crate::MAX_MAP_ENTRIES`] entries.
    MapEntryLimit,
    /// More than [`crate::MAX_COMPONENTS`] components.
    ComponentLimit,
    /// More than [`crate::MAX_AUTHENTICATORS`] signatures and MACs.
    AuthenticatorLimit,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("data ends inside an item"),
            Self::Malformed => f.write_str("malformed cbor"),
            Self::ChunkedString => f.write_str("string in chunks is not supported"),
            Self::InvalidUtf8 => f.write_str("text is not utf-8"),
            Self::UnexpectedType { expected } => write!(f, "expected {expected}"),
            Self::UnexpectedTag(tag) => write!(f, "unexpected tag {tag}, expected 107"),
            Self::BareManifest => f.write_str("manifest without envelope"),
            Self::UnsupportedVersion(version) => {
                write!(f, "manifest version {version} is not supported")
            }
            Self::MissingArgument => f.write_str("command without argument"),
            Self::CborDepthLimit => f.write_str("cbor nesting limit exceeded"),
            Self::SequenceDepthLimit => f.write_str("command sequence nesting limit exceeded"),
            Self::MapEntryLimit => f.write_str("map entry limit exceeded"),
            Self::ComponentLimit => f.write_str("component limit exceeded"),
            Self::AuthenticatorLimit => f.write_str("authentication block limit exceeded"),
        }
    }
}

/// The inspection stopped: nothing was judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Error {
    kind: ErrorKind,
    part: Part,
    offset: usize,
}

impl Error {
    pub(crate) const fn new(kind: ErrorKind, part: Part, offset: usize) -> Self {
        Self { kind, part, offset }
    }

    /// The reason.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Where in the structure.
    #[must_use]
    pub const fn part(&self) -> Part {
        self.part
    }

    /// Offset from the start of the input, in bytes.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// The input exceeds a limit of this crate. It may still be a valid
    /// manifest.
    #[must_use]
    pub const fn is_limit(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::CborDepthLimit
                | ErrorKind::SequenceDepthLimit
                | ErrorKind::MapEntryLimit
                | ErrorKind::ComponentLimit
                | ErrorKind::AuthenticatorLimit
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} in {} at offset {}", self.kind, self.part, self.offset)
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_names_reason_part_and_offset() {
        let error = Error::new(
            ErrorKind::UnexpectedType { expected: "array" },
            Part::Section(Section::Install),
            17,
        );
        assert_eq!(error.to_string(), "expected array in install at offset 17");
        assert!(!error.is_limit());
        assert!(Error::new(ErrorKind::MapEntryLimit, Part::Envelope, 0).is_limit());
    }
}
