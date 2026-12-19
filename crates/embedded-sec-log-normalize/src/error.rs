use core::fmt;

/// RFC 5424 header field that failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HeaderField {
    /// HOSTNAME (1..=255 PRINTUSASCII or NILVALUE).
    Hostname,
    /// APP-NAME (1..=48 PRINTUSASCII or NILVALUE).
    AppName,
    /// PROCID (1..=128 PRINTUSASCII or NILVALUE).
    ProcId,
    /// MSGID (1..=32 PRINTUSASCII or NILVALUE).
    MsgId,
}

impl fmt::Display for HeaderField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Hostname => "HOSTNAME",
            Self::AppName => "APP-NAME",
            Self::ProcId => "PROCID",
            Self::MsgId => "MSGID",
        })
    }
}

/// Errors returned by the line parsers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParseError {
    /// The line is empty (after removing a trailing line ending).
    Empty,
    /// The line exceeds [`crate::Limits::max_line_len`].
    LineTooLong,
    /// Missing or malformed `<PRI>` or PRIVAL outside `0..=191`.
    InvalidPri,
    /// Malformed RFC 5424 VERSION (not `1..=999` without leading zero).
    InvalidVersion,
    /// Well-formed RFC 5424 VERSION other than `1` (RFC 5424 §6.2.2 defines
    /// only version 1). Allowed with
    /// [`crate::Limits::allow_unknown_rfc5424_version`].
    UnsupportedVersion,
    /// Malformed or out-of-range timestamp.
    InvalidTimestamp,
    /// A header field is empty, too long or contains non-PRINTUSASCII bytes.
    InvalidField(HeaderField),
    /// A required single space separator is missing.
    MissingSpace,
    /// Malformed STRUCTURED-DATA.
    InvalidStructuredData,
    /// More SD-ELEMENTs than [`crate::Limits::max_sd_elements`].
    TooManySdElements,
    /// More SD-PARAMs than [`crate::Limits::max_sd_params`].
    TooManySdParams,
    /// The line does not follow the ESP-IDF log format.
    InvalidEspIdf,
    /// The line is not valid logfmt.
    InvalidLogfmt,
    /// More logfmt pairs than [`crate::Limits::max_logfmt_pairs`].
    TooManyPairs,
    /// [`crate::normalize`] could not recognise the line format.
    UnrecognizedFormat,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty line"),
            Self::LineTooLong => f.write_str("line exceeds configured maximum length"),
            Self::InvalidPri => f.write_str("invalid syslog priority"),
            Self::InvalidVersion => f.write_str("invalid syslog version"),
            Self::UnsupportedVersion => f.write_str("unsupported syslog version"),
            Self::InvalidTimestamp => f.write_str("invalid timestamp"),
            Self::InvalidField(field) => write!(f, "invalid {field} field"),
            Self::MissingSpace => f.write_str("missing space separator"),
            Self::InvalidStructuredData => f.write_str("invalid structured data"),
            Self::TooManySdElements => f.write_str("too many structured data elements"),
            Self::TooManySdParams => f.write_str("too many structured data parameters"),
            Self::InvalidEspIdf => f.write_str("invalid ESP-IDF log line"),
            Self::InvalidLogfmt => f.write_str("invalid logfmt line"),
            Self::TooManyPairs => f.write_str("too many logfmt pairs"),
            Self::UnrecognizedFormat => f.write_str("unrecognized log format"),
        }
    }
}

impl core::error::Error for ParseError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_and_names_field() {
        assert_eq!(
            ParseError::InvalidField(HeaderField::AppName).to_string(),
            "invalid APP-NAME field"
        );
        assert_eq!(ParseError::Empty.to_string(), "empty line");
        assert_eq!(
            ParseError::UnsupportedVersion.to_string(),
            "unsupported syslog version"
        );
    }
}
