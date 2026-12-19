//! Typed errors.

use core::fmt;

/// Structural errors from [`crate::SsdpMessage::parse`]. Semantic problems
/// are reported as findings by [`crate::validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The datagram was empty.
    Empty,
    /// The datagram exceeded [`crate::ParseLimits::max_message_len`].
    MessageTooLong,
    /// A line (without its CR LF) exceeded [`crate::ParseLimits::max_line_len`].
    LineTooLong,
    /// More header lines than the header capacity or
    /// [`crate::ParseLimits::max_headers`].
    TooManyHeaders,
    /// The start line was not `METHOD SP target SP version` or
    /// `HTTP/x.y SP 3DIGIT [SP reason]`.
    MalformedStartLine,
    /// A header line had no `:` or its name was not an HTTP token
    /// (RFC 9110 §5.6.2).
    MalformedHeader,
    /// A header line started with whitespace (obsolete line folding,
    /// rejected as RFC 9112 §5.2 permits).
    ObsoleteLineFolding,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty datagram",
            Self::MessageTooLong => "datagram exceeds length limit",
            Self::LineTooLong => "line exceeds length limit",
            Self::TooManyHeaders => "too many header lines",
            Self::MalformedStartLine => "malformed start line",
            Self::MalformedHeader => "malformed header line",
            Self::ObsoleteLineFolding => "obsolete line folding",
        })
    }
}

impl core::error::Error for Error {}

/// Errors from the header-value helpers in [`crate::fields`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FieldError {
    /// The expected directive or component was absent.
    Missing,
    /// Not a decimal number in range.
    BadNumber,
    /// URL scheme was not `http` or `https`.
    BadScheme,
    /// URL contained userinfo (`user@host`).
    Userinfo,
    /// URL port was not 1..=65535.
    BadPort,
    /// Value did not follow the expected syntax.
    BadSyntax,
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "value missing",
            Self::BadNumber => "invalid decimal number",
            Self::BadScheme => "url scheme is not http or https",
            Self::Userinfo => "url contains userinfo",
            Self::BadPort => "invalid url port",
            Self::BadSyntax => "invalid syntax",
        })
    }
}

impl core::error::Error for FieldError {}
