use core::fmt;

/// Errors from parsing hex pattern text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParseError {
    /// The text is empty.
    Empty,
    /// A character at `index` is neither a hex digit nor `?`.
    InvalidCharacter {
        /// Byte index in the text.
        index: usize,
    },
    /// Expected exactly one ASCII space between tokens at `index`.
    InvalidSeparator {
        /// Byte index in the text.
        index: usize,
    },
    /// A two-character byte token starting at `index` is incomplete (odd
    /// digit count or trailing space).
    TruncatedByte {
        /// Byte index in the text.
        index: usize,
    },
    /// More tokens than the output capacity.
    TooLong,
    /// Every token is `??`; such a pattern would match everywhere.
    AllWildcards,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty pattern"),
            Self::InvalidCharacter { index } => {
                write!(f, "invalid pattern character at index {index}")
            }
            Self::InvalidSeparator { index } => {
                write!(f, "expected a single space at index {index}")
            }
            Self::TruncatedByte { index } => write!(f, "incomplete byte token at index {index}"),
            Self::TooLong => f.write_str("pattern exceeds capacity"),
            Self::AllWildcards => f.write_str("pattern consists only of wildcards"),
        }
    }
}

impl core::error::Error for ParseError {}

/// Errors from rule validation and scanning. `rule` and `pattern` are
/// indices into the caller's slices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// A rule has no patterns.
    NoPatterns {
        /// Rule index.
        rule: usize,
    },
    /// `AtLeast(n)` with `n == 0` or `n` greater than the pattern count.
    InvalidCondition {
        /// Rule index.
        rule: usize,
    },
    /// A pattern has no bytes.
    EmptyPattern {
        /// Rule index.
        rule: usize,
        /// Pattern index within the rule.
        pattern: usize,
    },
    /// A pattern consists only of full wildcards.
    AllWildcards {
        /// Rule index.
        rule: usize,
        /// Pattern index within the rule.
        pattern: usize,
    },
    /// A pattern is longer than `CARRY + 1` bytes, so a match spanning a
    /// chunk boundary could be missed.
    PatternLongerThanCarry {
        /// Rule index.
        rule: usize,
        /// Pattern index within the rule.
        pattern: usize,
    },
    /// `Within { start, end }` with `start > end`.
    InvalidOffsetRange {
        /// Rule index.
        rule: usize,
        /// Pattern index within the rule.
        pattern: usize,
    },
    /// The rules contain more patterns in total than `MAX_PATTERNS`.
    TooManyPatterns,
    /// [`Scanner::finish`](crate::Scanner::finish) was already called.
    ScanFinished,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPatterns { rule } => write!(f, "rule {rule} has no patterns"),
            Self::InvalidCondition { rule } => write!(f, "rule {rule} has an invalid condition"),
            Self::EmptyPattern { rule, pattern } => {
                write!(f, "rule {rule} pattern {pattern} is empty")
            }
            Self::AllWildcards { rule, pattern } => {
                write!(f, "rule {rule} pattern {pattern} consists only of wildcards")
            }
            Self::PatternLongerThanCarry { rule, pattern } => write!(
                f,
                "rule {rule} pattern {pattern} is longer than the carry buffer allows"
            ),
            Self::InvalidOffsetRange { rule, pattern } => {
                write!(f, "rule {rule} pattern {pattern} has start > end")
            }
            Self::TooManyPatterns => f.write_str("too many patterns for scanner capacity"),
            Self::ScanFinished => f.write_str("scan already finished"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_messages() {
        assert_eq!(
            ParseError::InvalidCharacter { index: 3 }.to_string(),
            "invalid pattern character at index 3"
        );
        assert_eq!(
            Error::EmptyPattern { rule: 1, pattern: 2 }.to_string(),
            "rule 1 pattern 2 is empty"
        );
        assert_eq!(Error::ScanFinished.to_string(), "scan already finished");
    }
}
