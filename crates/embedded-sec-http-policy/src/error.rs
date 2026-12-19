//! Error type for raw response-head parsing.

use core::fmt;

/// Errors from `evaluate_response_bytes` (feature `httparse`).
///
/// Mirrors `httparse::Error` so no foreign type appears in this crate's
/// public API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The response head ended before the blank line terminating headers.
    Incomplete,
    /// Invalid byte in a header name.
    InvalidHeaderName,
    /// Invalid byte in a header value.
    InvalidHeaderValue,
    /// Invalid line ending.
    InvalidNewLine,
    /// Invalid status line.
    InvalidStatus,
    /// Invalid token.
    InvalidToken,
    /// More header lines than the fixed parse buffer holds
    /// (`MAX_RAW_HEADERS`, feature `httparse`).
    TooManyHeaders,
    /// Invalid HTTP version.
    InvalidVersion,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Incomplete => "incomplete http response head",
            Self::InvalidHeaderName => "invalid header name",
            Self::InvalidHeaderValue => "invalid header value",
            Self::InvalidNewLine => "invalid line ending",
            Self::InvalidStatus => "invalid status line",
            Self::InvalidToken => "invalid token",
            Self::TooManyHeaders => "too many headers for parse buffer",
            Self::InvalidVersion => "invalid http version",
        })
    }
}

impl core::error::Error for Error {}
