use core::fmt;

/// Errors returned when building findings or finding sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// A finding code was empty.
    EmptyCode,
    /// A finding code was longer than [`crate::MAX_CODE_LEN`] bytes.
    CodeTooLong,
    /// A finding code contained a byte outside the allowed charset.
    InvalidCodeChar {
        /// Zero-based byte position of the first offending byte.
        position: u8,
    },
    /// A subject value was empty.
    EmptySubject,
    /// A text value did not fit its fixed capacity.
    TextTooLong,
    /// The finding already holds [`crate::MAX_EVIDENCE`] evidence references.
    EvidenceFull,
    /// `offset + length` of a byte-range evidence reference overflows `u64`.
    RangeOverflow,
    /// The finding set is full and the finding is not a duplicate.
    SetFull,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCode => f.write_str("finding code is empty"),
            Self::CodeTooLong => f.write_str("finding code is too long"),
            Self::InvalidCodeChar { position } => {
                write!(f, "invalid finding code character at byte {position}")
            }
            Self::EmptySubject => f.write_str("subject value is empty"),
            Self::TextTooLong => f.write_str("text exceeds fixed capacity"),
            Self::EvidenceFull => f.write_str("evidence reference capacity exhausted"),
            Self::RangeOverflow => f.write_str("evidence byte range overflows u64"),
            Self::SetFull => f.write_str("finding set capacity exhausted"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_without_trailing_period() {
        let all = [
            Error::EmptyCode,
            Error::CodeTooLong,
            Error::InvalidCodeChar { position: 3 },
            Error::EmptySubject,
            Error::TextTooLong,
            Error::EvidenceFull,
            Error::RangeOverflow,
            Error::SetFull,
        ];
        for e in all {
            let s = e.to_string();
            assert!(!s.is_empty());
            assert!(!s.ends_with('.'));
            assert_eq!(s, s.to_lowercase());
        }
        assert_eq!(
            Error::InvalidCodeChar { position: 3 }.to_string(),
            "invalid finding code character at byte 3"
        );
    }
}
