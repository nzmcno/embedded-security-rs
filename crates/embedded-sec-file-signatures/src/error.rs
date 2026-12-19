use core::fmt;

/// Problems found by [`crate::validate_rules`] in a rule table. `rule` is the
/// index of the offending rule in the slice.
///
/// Identification itself never fails; malformed rules simply never match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The rule has no patterns, so it can never match.
    NoPatterns {
        /// Index of the rule.
        rule: usize,
    },
    /// A pattern has zero expected bytes.
    EmptyPattern {
        /// Index of the rule.
        rule: usize,
    },
    /// A pattern's mask length differs from its byte length.
    MaskLengthMismatch {
        /// Index of the rule.
        rule: usize,
    },
    /// A pattern ends beyond the inspection limit, so it can never match.
    PatternBeyondLimit {
        /// Index of the rule.
        rule: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPatterns { rule } => write!(f, "rule {rule} has no patterns"),
            Self::EmptyPattern { rule } => write!(f, "rule {rule} has an empty pattern"),
            Self::MaskLengthMismatch { rule } => {
                write!(f, "rule {rule} has a mask whose length differs from its bytes")
            }
            Self::PatternBeyondLimit { rule } => {
                write!(f, "rule {rule} has a pattern beyond the inspection limit")
            }
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_mentions_rule_index() {
        for e in [
            Error::NoPatterns { rule: 7 },
            Error::EmptyPattern { rule: 7 },
            Error::MaskLengthMismatch { rule: 7 },
            Error::PatternBeyondLimit { rule: 7 },
        ] {
            assert!(e.to_string().contains('7'));
        }
    }
}
