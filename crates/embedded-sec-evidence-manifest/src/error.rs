use core::fmt;

/// Errors from building or serializing a manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Case/engagement id is empty, too long or has a forbidden character.
    InvalidCaseId,
    /// Creator tool id is empty, too long or has a forbidden character.
    InvalidToolId,
    /// Artifact id violates the file-name policy.
    InvalidArtifactId,
    /// Source description is empty, too long or not printable ASCII.
    InvalidSource,
    /// Timestamp is after 9999-12-31T23:59:59Z.
    TimestampOutOfRange,
    /// Integer exceeds 2^53 − 1 and cannot be represented exactly in JSON.
    ValueOutOfRange,
    /// An entry with the same artifact id is already present.
    DuplicateId,
    /// The manifest is full.
    CapacityExceeded,
    /// No entry with the requested artifact id.
    NotFound,
    /// The output buffer is too small.
    BufferTooSmall,
    /// The `core::fmt::Write` sink reported an error.
    Write,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidCaseId => "invalid case id",
            Self::InvalidToolId => "invalid creator tool id",
            Self::InvalidArtifactId => "invalid artifact id",
            Self::InvalidSource => "invalid source description",
            Self::TimestampOutOfRange => "timestamp out of range",
            Self::ValueOutOfRange => "integer exceeds 2^53 - 1",
            Self::DuplicateId => "duplicate artifact id",
            Self::CapacityExceeded => "manifest capacity exceeded",
            Self::NotFound => "artifact id not found",
            Self::BufferTooSmall => "output buffer too small",
            Self::Write => "output sink error",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for Error {}

/// What was wrong with a `sha256sum` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParseErrorKind {
    /// The line is empty.
    EmptyLine,
    /// The line exceeds [`MAX_LINE_LEN`](crate::MAX_LINE_LEN) bytes.
    LineTooLong,
    /// The input ends without a final `\n`.
    MissingNewline,
    /// The line starts with `\` (GNU escaped-name form, unsupported).
    UnsupportedEscape,
    /// The line ends with `\r` (CRLF, unsupported).
    UnsupportedLineEnding,
    /// The digest is not exactly 64 hexadecimal characters.
    InvalidHex,
    /// The digest is not followed by exactly two spaces (binary-mode ` *` and
    /// tabs are unsupported).
    InvalidSeparator,
    /// The file name violates the artifact-id policy.
    InvalidName,
}

impl fmt::Display for ParseErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::EmptyLine => "empty line",
            Self::LineTooLong => "line too long",
            Self::MissingNewline => "missing final newline",
            Self::UnsupportedEscape => "escaped file names are unsupported",
            Self::UnsupportedLineEnding => "CRLF line endings are unsupported",
            Self::InvalidHex => "digest is not 64 hex characters",
            Self::InvalidSeparator => "digest must be followed by two spaces",
            Self::InvalidName => "file name violates the artifact id policy",
        };
        f.write_str(msg)
    }
}

/// A `sha256sum` parse error with its 1-based line number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ParseError {
    /// 1-based line number (saturating).
    pub line: u32,
    /// What was wrong.
    pub kind: ParseErrorKind,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.kind)
    }
}

impl core::error::Error for ParseError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn parse_error_display() {
        let e = ParseError {
            line: 3,
            kind: ParseErrorKind::InvalidHex,
        };
        assert_eq!(e.to_string(), "line 3: digest is not 64 hex characters");
    }

    #[test]
    fn error_display_non_empty() {
        for e in [Error::InvalidCaseId, Error::Write, Error::BufferTooSmall] {
            assert!(!e.to_string().is_empty());
        }
    }
}
