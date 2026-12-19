use core::fmt;

/// Why a `Cargo.lock` text was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LockErrorKind {
    /// Line longer than [`crate::LockLimits::max_line_len`].
    LineTooLong,
    /// More lines than [`crate::LockLimits::max_lines`].
    TooManyLines,
    /// More `[[package]]` stanzas than [`crate::LockLimits::max_packages`].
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
        })
    }
}

/// A `Cargo.lock` error with its 1-based line number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct LockError {
    /// 1-based line number (for stanza-level errors: the `[[package]]` line).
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
    /// A token in a position the grammar does not allow. This includes a
    /// lowercase or mixed-case operator (`and`, `Or`, ...): operators are
    /// matched case-sensitively (SPDX 2.3 D.2) and only the uppercase forms
    /// are recognised, so such words lex as license identifiers.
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
    }
}
