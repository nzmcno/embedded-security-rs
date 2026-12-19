use core::fmt;

/// Errors returned by the writers in this crate.
///
/// Misuse errors (everything except [`Error::Write`] and [`Error::BufferFull`])
/// are detected *before* any output is produced, so the output written so far
/// is still a valid prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The underlying `core::fmt::Write` sink failed (typically: it is full).
    ///
    /// A [`crate::JsonWriter`] or [`crate::TableWriter`] that returned this
    /// error is poisoned and returns it for every later call; its output is
    /// truncated and must be discarded.
    Write,
    /// Opening another container would exceed the writer's `DEPTH` limit.
    DepthExceeded,
    /// A key was written at top level or inside an array.
    KeyOutsideObject,
    /// A value was written inside an object without a preceding key.
    ExpectedKey,
    /// A key was followed by another key or by the end of the object.
    KeyWithoutValue,
    /// A container end did not match the innermost open container
    /// (or no container was open).
    UnbalancedEnd,
    /// A complete top-level JSON value was already written.
    AlreadyComplete,
    /// `finish` was called while a container is open or before any value was written.
    Incomplete,
    /// The CBOR output buffer cannot hold the next data item; nothing was written.
    BufferFull,
    /// A CBOR map length does not fit the item counter (`pairs × 2` overflows `u64`).
    LengthOverflow,
    /// A table column has width 0.
    InvalidColumn,
    /// A table row has a different number of cells than the table has columns.
    ColumnCountMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Write => "output sink write failed",
            Self::DepthExceeded => "nesting depth limit exceeded",
            Self::KeyOutsideObject => "key written outside an object",
            Self::ExpectedKey => "value written in an object without a key",
            Self::KeyWithoutValue => "key not followed by a value",
            Self::UnbalancedEnd => "container end does not match an open container",
            Self::AlreadyComplete => "a complete top-level value was already written",
            Self::Incomplete => "output is incomplete",
            Self::BufferFull => "output buffer full",
            Self::LengthOverflow => "container length overflows the item counter",
            Self::InvalidColumn => "invalid table column",
            Self::ColumnCountMismatch => "row cell count does not match column count",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for Error {}

impl From<fmt::Error> for Error {
    fn from(_: fmt::Error) -> Self {
        Self::Write
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_without_trailing_punctuation() {
        let all = [
            Error::Write,
            Error::DepthExceeded,
            Error::KeyOutsideObject,
            Error::ExpectedKey,
            Error::KeyWithoutValue,
            Error::UnbalancedEnd,
            Error::AlreadyComplete,
            Error::Incomplete,
            Error::BufferFull,
            Error::LengthOverflow,
            Error::InvalidColumn,
            Error::ColumnCountMismatch,
        ];
        for e in all {
            let s = e.to_string();
            assert!(!s.is_empty());
            assert!(!s.ends_with('.'));
            assert_eq!(s, s.to_lowercase());
        }
    }

    #[test]
    fn fmt_error_maps_to_write() {
        assert_eq!(Error::from(fmt::Error), Error::Write);
    }
}
