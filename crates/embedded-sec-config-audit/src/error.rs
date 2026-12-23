use core::fmt;

/// Errors building configuration entries or tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConfigError {
    /// Key is empty, longer than [`crate::MAX_KEY_LEN`] or not `[A-Za-z0-9_.-]`.
    InvalidKey,
    /// A fixed-capacity table is full.
    CapacityExceeded,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidKey => "invalid configuration key",
            Self::CapacityExceeded => "configuration table capacity exceeded",
        })
    }
}

impl core::error::Error for ConfigError {}

/// Why a rule is malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RuleErrorKind {
    /// Rule id is empty.
    EmptyId,
    /// Rule key is not a valid configuration key.
    InvalidKey,
    /// `IntRange` with `min > max`.
    InvalidRange,
    /// `OneOf` with an empty set.
    EmptySet,
}

impl fmt::Display for RuleErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyId => "empty rule id",
            Self::InvalidKey => "invalid rule key",
            Self::InvalidRange => "range minimum exceeds maximum",
            Self::EmptySet => "empty value set",
        })
    }
}

/// A malformed rule and its index in the rule slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RuleError {
    /// Index of the offending rule.
    pub index: usize,
    /// What is wrong.
    pub kind: RuleErrorKind,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rule {}: {}", self.index, self.kind)
    }
}

impl core::error::Error for RuleError {}

/// Why an `sdkconfig` line was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SdkconfigErrorKind {
    /// Line longer than [`crate::MAX_SDKCONFIG_LINE_LEN`].
    LineTooLong,
    /// Key before `=` is not a valid configuration key.
    InvalidKey,
    /// Non-comment, non-blank line without `=`.
    MissingEquals,
    /// Quoted value without closing quote.
    UnterminatedString,
    /// Bytes after the closing quote.
    TrailingData,
    /// Carriage return that is not part of the line ending. ESP-IDF ends a line there, so
    /// it could read an assignment that a comment seems to contain.
    StrayCarriageReturn,
    /// Assignment or `# KEY is not set` after white space. ESP-IDF ignores such a line in
    /// `sdkconfig`, but reads it in `sdkconfig.defaults`.
    IndentedAssignment,
    /// The scratch buffer for unescaped strings is exhausted.
    ScratchExhausted,
    /// The destination table is full.
    TableFull,
    /// More lines than [`crate::SdkconfigOptions::max_lines`].
    TooManyLines,
}

impl fmt::Display for SdkconfigErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LineTooLong => "line too long",
            Self::InvalidKey => "invalid key",
            Self::MissingEquals => "missing '='",
            Self::UnterminatedString => "unterminated string",
            Self::TrailingData => "trailing data after string",
            Self::StrayCarriageReturn => "carriage return inside a line",
            Self::IndentedAssignment => "indented assignment, which esp-idf ignores in sdkconfig",
            Self::ScratchExhausted => "scratch buffer exhausted",
            Self::TableFull => "configuration table full",
            Self::TooManyLines => "too many lines",
        })
    }
}

/// An `sdkconfig` error with its 1-based line number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SdkconfigError {
    /// 1-based line number.
    pub line: u32,
    /// What is wrong.
    pub kind: SdkconfigErrorKind,
}

impl fmt::Display for SdkconfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sdkconfig line {}: {}", self.line, self.kind)
    }
}

impl core::error::Error for SdkconfigError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn displays() {
        let e = SdkconfigError {
            line: 3,
            kind: SdkconfigErrorKind::MissingEquals,
        };
        assert_eq!(e.to_string(), "sdkconfig line 3: missing '='");
        let r = RuleError {
            index: 1,
            kind: RuleErrorKind::InvalidRange,
        };
        assert_eq!(r.to_string(), "rule 1: range minimum exceeds maximum");
        assert_eq!(ConfigError::InvalidKey.to_string(), "invalid configuration key");
    }
}
