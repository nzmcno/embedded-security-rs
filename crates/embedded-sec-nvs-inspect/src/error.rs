use core::fmt;

/// Errors returned when the supplied bytes cannot be treated as NVS pages at all.
///
/// Problems *inside* well-sized pages (CRC, state, span, ...) are reported as
/// [`Finding`](crate::Finding)s, not errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input is empty.
    Empty,
    /// The partition length is not a multiple of the 4096-byte page size.
    NotPageAligned {
        /// Supplied length in bytes.
        len: usize,
    },
    /// A single page slice is not exactly 4096 bytes.
    PageLength {
        /// Supplied length in bytes.
        len: usize,
    },
    /// The partition has more pages than a `u32` page index can address.
    TooManyPages,
    /// Input ended before a fixed-size structure was complete.
    Truncated {
        /// Bytes required.
        needed: usize,
        /// Bytes available.
        available: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("input is empty"),
            Self::NotPageAligned { len } => {
                write!(f, "length {len} is not a multiple of the 4096-byte page size")
            }
            Self::PageLength { len } => write!(f, "page slice is {len} bytes, expected 4096"),
            Self::TooManyPages => f.write_str("too many pages for a u32 page index"),
            Self::Truncated { needed, available } => {
                write!(f, "input truncated: need {needed} bytes, have {available}")
            }
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_texts() {
        assert_eq!(std::format!("{}", Error::Empty), "input is empty");
        assert_eq!(
            std::format!("{}", Error::NotPageAligned { len: 5 }),
            "length 5 is not a multiple of the 4096-byte page size"
        );
        assert_eq!(
            std::format!("{}", Error::Truncated { needed: 68, available: 3 }),
            "input truncated: need 68 bytes, have 3"
        );
    }
}
