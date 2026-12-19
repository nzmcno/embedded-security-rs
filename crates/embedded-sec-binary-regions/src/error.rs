use core::fmt;

/// Errors returned by this crate.
///
/// Problems found while *validating* a region list are reported as
/// [`Finding`](crate::Finding)s, not as errors. Errors describe invalid
/// arguments or exhausted fixed capacities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// `offset + len` (or another position computation) exceeds `u64::MAX`.
    OffsetOverflow,
    /// An alignment of zero was supplied.
    InvalidAlignment,
    /// A label was longer than [`Label::MAX_LEN`](crate::Label::MAX_LEN) or
    /// contained a character outside `[A-Za-z0-9._-]`.
    InvalidLabel,
    /// A fixed-capacity container is full.
    CapacityExceeded,
    /// The region overlaps a region already stored in a
    /// [`RegionMap`](crate::RegionMap).
    Overlap,
    /// An empty (zero-length) region was supplied where it is not allowed.
    EmptyRegion,
    /// More regions were supplied than
    /// [`ValidationPolicy::max_regions`](crate::ValidationPolicy::max_regions).
    TooManyRegions,
    /// A minimum run length of zero was supplied to the fill-run scanner.
    InvalidMinLength,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::OffsetOverflow => "offset arithmetic overflows u64",
            Self::InvalidAlignment => "alignment must be non-zero",
            Self::InvalidLabel => "invalid region label",
            Self::CapacityExceeded => "fixed capacity exceeded",
            Self::Overlap => "region overlaps an existing region",
            Self::EmptyRegion => "empty region not allowed here",
            Self::TooManyRegions => "too many regions for the validation policy",
            Self::InvalidMinLength => "minimum run length must be non-zero",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_without_trailing_punctuation() {
        let all = [
            Error::OffsetOverflow,
            Error::InvalidAlignment,
            Error::InvalidLabel,
            Error::CapacityExceeded,
            Error::Overlap,
            Error::EmptyRegion,
            Error::TooManyRegions,
            Error::InvalidMinLength,
        ];
        for e in all {
            let s = e.to_string();
            assert!(!s.is_empty());
            assert!(!s.ends_with('.'));
            assert!(s.chars().next().is_some_and(|c| c.is_ascii_lowercase()));
        }
    }
}
