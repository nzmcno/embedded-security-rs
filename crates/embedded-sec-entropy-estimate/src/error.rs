use core::fmt;

/// Errors returned by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// No bytes were supplied, so no estimate exists.
    EmptyInput,
    /// A window size or step of zero was requested.
    InvalidWindow,
    /// The low threshold is above the high threshold.
    InvalidThresholds,
    /// An intermediate value did not fit its integer type.
    Overflow,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => f.write_str("no input bytes supplied"),
            Self::InvalidWindow => f.write_str("window size and step must be non-zero"),
            Self::InvalidThresholds => {
                f.write_str("low threshold must not exceed high threshold")
            }
            Self::Overflow => f.write_str("arithmetic overflow in estimate"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_is_non_empty_for_every_variant() {
        for e in [
            Error::EmptyInput,
            Error::InvalidWindow,
            Error::InvalidThresholds,
            Error::Overflow,
        ] {
            assert!(!e.to_string().is_empty());
        }
    }
}
