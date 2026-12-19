use core::fmt;

/// Errors returned by the item tokenizer.
///
/// [`inspect`](crate::inspect()) never returns an error; it converts tokenizer
/// errors into [`FindingKind::Truncated`](crate::FindingKind::Truncated).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// An item's prefix announces more bytes than remain in the input.
    Truncated {
        /// Byte offset of the item prefix.
        offset: usize,
        /// Bytes the item needs, including its prefix (and long-item header).
        needed: usize,
        /// Bytes remaining from `offset`.
        available: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated {
                offset,
                needed,
                available,
            } => write!(
                f,
                "item at offset {offset} truncated: needs {needed} bytes, {available} available"
            ),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_mentions_offset_and_sizes() {
        let text = Error::Truncated {
            offset: 7,
            needed: 5,
            available: 2,
        }
        .to_string();
        assert!(text.contains("offset 7"));
        assert!(text.contains("needs 5"));
        assert!(text.contains("2 available"));
    }
}
