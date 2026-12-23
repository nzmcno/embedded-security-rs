//! Typed errors for version parsing and range evaluation.

use core::fmt;

/// Part of a SemVer 2.0.0 string that an error refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VersionPart {
    /// Major version number.
    Major,
    /// Minor version number.
    Minor,
    /// Patch version number.
    Patch,
    /// Pre-release identifiers (after `-`).
    Prerelease,
    /// Build metadata identifiers (after `+`).
    Build,
}

impl fmt::Display for VersionPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Major => "major",
            Self::Minor => "minor",
            Self::Patch => "patch",
            Self::Prerelease => "pre-release",
            Self::Build => "build metadata",
        })
    }
}

/// A string is not a valid SemVer 2.0.0 version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VersionError {
    /// The string is empty.
    Empty,
    /// The string is longer than [`crate::MAX_VERSION_LEN`] bytes.
    TooLong,
    /// The version core does not have exactly three dot-separated components.
    CoreComponentCount,
    /// An identifier or core component is empty (e.g. `1..2`, `1.2.3-`, `1.2.3+a..b`).
    EmptyIdentifier(VersionPart),
    /// A byte outside the allowed set (`[0-9]` for the core, `[0-9A-Za-z-]` otherwise).
    InvalidCharacter(VersionPart),
    /// A numeric core component or numeric pre-release identifier has a leading zero.
    LeadingZero(VersionPart),
    /// A core component does not fit in `u64`.
    NumericOverflow(VersionPart),
}

impl fmt::Display for VersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty version string"),
            Self::TooLong => f.write_str("version string too long"),
            Self::CoreComponentCount => {
                f.write_str("version core must have exactly three components")
            }
            Self::EmptyIdentifier(part) => write!(f, "empty {part} identifier"),
            Self::InvalidCharacter(part) => write!(f, "invalid character in {part}"),
            Self::LeadingZero(part) => write!(f, "leading zero in numeric {part} identifier"),
            Self::NumericOverflow(part) => write!(f, "{part} number does not fit in 64 bits"),
        }
    }
}

impl core::error::Error for VersionError {}

/// Invalid data met while evaluating an advisory range.
///
/// At the matcher level ([`crate::evaluate_advisory`], [`crate::match_inventory`]) these
/// errors are reported as [`crate::IndeterminateReason::Invalid`] instead of a guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The inventory version is not valid SemVer 2.0.0.
    PackageVersion(VersionError),
    /// An event version is not valid SemVer 2.0.0 (and is not a permitted special value).
    EventVersion {
        /// Index of the offending event in the range's `events` slice.
        index: usize,
        /// Parse error.
        error: VersionError,
    },
    /// The range has no `introduced` event (OSV requires at least one).
    NoIntroducedEvent,
    /// The range has both `fixed` and `last_affected` events (OSV forbids this).
    FixedAndLastAffected,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PackageVersion(e) => write!(f, "invalid package version: {e}"),
            Self::EventVersion { index, error } => {
                write!(f, "invalid version in range event {index}: {error}")
            }
            Self::NoIntroducedEvent => f.write_str("range has no introduced event"),
            Self::FixedAndLastAffected => {
                f.write_str("range mixes fixed and last_affected events")
            }
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::PackageVersion(e) | Self::EventVersion { error: e, .. } => Some(e),
            Self::NoIntroducedEvent | Self::FixedAndLastAffected => None,
        }
    }
}

/// The configured work budget ran out before an advisory was fully evaluated.
///
/// No verdict exists in this case; the package must not be treated as unaffected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WorkBudgetExhausted;

impl fmt::Display for WorkBudgetExhausted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("work budget exhausted before evaluation finished")
    }
}

impl core::error::Error for WorkBudgetExhausted {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::error::Error as _;
    use std::string::ToString;

    #[test]
    fn display_names_the_offending_part() {
        assert_eq!(
            VersionError::LeadingZero(VersionPart::Prerelease).to_string(),
            "leading zero in numeric pre-release identifier"
        );
        assert_eq!(
            Error::EventVersion {
                index: 3,
                error: VersionError::Empty
            }
            .to_string(),
            "invalid version in range event 3: empty version string"
        );
        assert_eq!(
            WorkBudgetExhausted.to_string(),
            "work budget exhausted before evaluation finished"
        );
    }

    #[test]
    fn source_exposes_the_version_error() {
        assert!(Error::PackageVersion(VersionError::Empty).source().is_some());
        let event = Error::EventVersion {
            index: 0,
            error: VersionError::TooLong,
        };
        assert!(event.source().is_some());
        assert!(Error::NoIntroducedEvent.source().is_none());
        assert!(Error::FixedAndLastAffected.source().is_none());
    }
}
