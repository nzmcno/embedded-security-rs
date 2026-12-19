use core::fmt;

/// Errors returned by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// No samples have been supplied.
    Empty,
    /// The statistic needs more samples (e.g. sample variance needs two).
    NotEnoughSamples,
    /// An accumulator or intermediate value did not fit its integer type.
    Overflow,
    /// A parameter is outside its documented range.
    InvalidParameter,
    /// The low threshold is not strictly below the high threshold.
    InvalidThresholds,
    /// Histogram edges are not strictly increasing.
    InvalidEdges,
    /// A caller buffer has the wrong length.
    LengthMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "no samples",
            Self::NotEnoughSamples => "not enough samples for this statistic",
            Self::Overflow => "arithmetic overflow",
            Self::InvalidParameter => "parameter out of range",
            Self::InvalidThresholds => "low threshold must be below high threshold",
            Self::InvalidEdges => "histogram edges must be strictly increasing",
            Self::LengthMismatch => "buffer length mismatch",
        })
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
            Error::Empty,
            Error::NotEnoughSamples,
            Error::Overflow,
            Error::InvalidParameter,
            Error::InvalidThresholds,
            Error::InvalidEdges,
            Error::LengthMismatch,
        ] {
            assert!(!e.to_string().is_empty());
        }
    }
}
