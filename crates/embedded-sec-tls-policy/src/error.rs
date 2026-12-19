use core::fmt;

/// Errors returned by the stand-alone hostname validation helper.
///
/// Policy evaluation itself never fails: problems are reported as findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The hostname was empty (after removing one trailing dot).
    EmptyHostname,
    /// The hostname exceeded 253 octets.
    HostnameTooLong,
    /// A label was empty (for example `a..b`).
    EmptyLabel,
    /// A label exceeded 63 octets.
    LabelTooLong,
    /// A label contained a character other than ASCII letters, digits and
    /// interior hyphens.
    InvalidHostnameCharacter,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyHostname => "hostname is empty",
            Self::HostnameTooLong => "hostname exceeds 253 octets",
            Self::EmptyLabel => "hostname contains an empty label",
            Self::LabelTooLong => "hostname label exceeds 63 octets",
            Self::InvalidHostnameCharacter => "hostname contains an invalid character",
        })
    }
}

impl core::error::Error for Error {}
