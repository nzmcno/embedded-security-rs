use core::fmt;

/// Why a `Cargo.lock` text was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LockErrorKind {
    /// Line longer than [`crate::LockLimits::max_line_len`].
    LineTooLong,
    /// More lines than [`crate::LockLimits::max_lines`].
    TooManyLines,
    /// More `[[package]]` and `[root]` stanzas than [`crate::LockLimits::max_packages`].
    TooManyPackages,
    /// An array has more items than [`crate::LockLimits::max_array_items`].
    TooManyArrayItems,
    /// Valid TOML (possibly) but outside the supported subset.
    UnsupportedSyntax,
    /// String contains a control character.
    InvalidString,
    /// A package stanza has no `name`.
    MissingName,
    /// A package stanza has no `version`.
    MissingVersion,
    /// A key appears twice in one stanza.
    DuplicateKey,
    /// End of input inside a multi-line array.
    UnterminatedArray,
    /// The destination [`crate::PackageTable`] is full.
    TableFull,
    /// The root `version` key is not the integer `3` or `4` (the lockfile
    /// format versions this reader's subset was written against), or it
    /// appears with a non-integer value. Files without a root `version`
    /// (formats v1/v2) are not affected.
    UnsupportedFormatVersion,
}

impl fmt::Display for LockErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LineTooLong => "line too long",
            Self::TooManyLines => "too many lines",
            Self::TooManyPackages => "too many packages",
            Self::TooManyArrayItems => "too many array items",
            Self::UnsupportedSyntax => "unsupported syntax",
            Self::InvalidString => "invalid string",
            Self::MissingName => "package without name",
            Self::MissingVersion => "package without version",
            Self::DuplicateKey => "duplicate key",
            Self::UnterminatedArray => "unterminated array",
            Self::TableFull => "package table full",
            Self::UnsupportedFormatVersion => "unsupported lockfile format version",
        })
    }
}

/// A `Cargo.lock` error with its 1-based line number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct LockError {
    /// 1-based line number (for stanza-level errors: the `[[package]]` or `[root]` line).
    pub line: u32,
    /// What is wrong.
    pub kind: LockErrorKind,
}

impl LockError {
    pub(crate) const fn new(line: u32, kind: LockErrorKind) -> Self {
        Self { line, kind }
    }
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cargo.lock line {}: {}", self.line, self.kind)
    }
}

impl core::error::Error for LockError {}

/// SPDX license expression errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SpdxError {
    /// No tokens.
    Empty,
    /// A byte that cannot start a token, a stray `+`, or a malformed id.
    InvalidToken,
    /// A token in a position the grammar does not allow (e.g. a trailing
    /// `AND`, two operands without an operator, a non-identifier after
    /// `WITH`).
    UnexpectedToken,
    /// Unbalanced parentheses.
    UnbalancedParens,
    /// Nesting deeper than [`crate::SpdxLimits::max_depth`].
    TooDeep,
    /// More tokens than [`crate::SpdxLimits::max_tokens`].
    TooManyTokens,
    /// More nodes than the expression's capacity `N`.
    CapacityExceeded,
    /// Malformed `LicenseRef-` / `DocumentRef-` reference (or `+` on a reference).
    InvalidLicenseRef,
    /// A word equal to `AND`, `OR` or `WITH` ignoring ASCII case that is not
    /// an operator in the current mode: lowercase without
    /// [`crate::SpdxLimits::allow_lowercase_operators`], mixed case, or with
    /// a `+` suffix. Such words are not SPDX license ids (SPDX 2.3 D.1:
    /// `license-id` comes from the SPDX License List; D.2: operators are
    /// case-sensitive), so they are rejected rather than read as ids.
    OperatorAsIdentifier,
}

impl fmt::Display for SpdxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty license expression",
            Self::InvalidToken => "invalid token in license expression",
            Self::UnexpectedToken => "unexpected token in license expression",
            Self::UnbalancedParens => "unbalanced parentheses in license expression",
            Self::TooDeep => "license expression nested too deeply",
            Self::TooManyTokens => "too many tokens in license expression",
            Self::CapacityExceeded => "license expression exceeds node capacity",
            Self::InvalidLicenseRef => "invalid license reference",
            Self::OperatorAsIdentifier => "operator word used as a license identifier",
        })
    }
}

impl core::error::Error for SpdxError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn displays() {
        assert_eq!(
            LockError::new(7, LockErrorKind::DuplicateKey).to_string(),
            "Cargo.lock line 7: duplicate key"
        );
        assert_eq!(SpdxError::TooDeep.to_string(), "license expression nested too deeply");
        assert_eq!(
            SpdxError::OperatorAsIdentifier.to_string(),
            "operator word used as a license identifier"
        );
        assert_eq!(
            LockError::new(1, LockErrorKind::UnsupportedFormatVersion).to_string(),
            "Cargo.lock line 1: unsupported lockfile format version"
        );
    }
}
