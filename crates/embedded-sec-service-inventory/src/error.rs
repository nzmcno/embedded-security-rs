use core::fmt;

/// Errors returned by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The authorization (engagement/scope) reference was empty.
    ///
    /// Every record must be tied to an explicit authorization; see
    /// [`AuthorizationRef`](crate::AuthorizationRef).
    MissingAuthorization,
    /// The inventory is pinned to a scope and the observation carries a
    /// different authorization reference.
    AuthorizationMismatch,
    /// A label contained a byte outside the permitted character set.
    InvalidCharacter,
    /// A label was longer than its fixed capacity.
    FieldTooLong,
    /// A label that must not be empty was empty.
    EmptyField,
    /// Port 0 is not a valid service port.
    InvalidPort,
    /// The inventory is full; no record was evicted.
    CapacityExhausted,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingAuthorization => "missing authorization reference",
            Self::AuthorizationMismatch => "authorization reference does not match inventory scope",
            Self::InvalidCharacter => "label contains a character outside the permitted set",
            Self::FieldTooLong => "label exceeds its capacity",
            Self::EmptyField => "label is empty",
            Self::InvalidPort => "port 0 is not a valid service port",
            Self::CapacityExhausted => "inventory capacity exhausted",
        })
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_and_unpunctuated() {
        let all = [
            Error::MissingAuthorization,
            Error::AuthorizationMismatch,
            Error::InvalidCharacter,
            Error::FieldTooLong,
            Error::EmptyField,
            Error::InvalidPort,
            Error::CapacityExhausted,
        ];
        for e in all {
            let s = e.to_string();
            assert!(!s.is_empty());
            assert!(!s.ends_with('.'));
            assert_eq!(s, s.to_lowercase());
        }
    }
}
