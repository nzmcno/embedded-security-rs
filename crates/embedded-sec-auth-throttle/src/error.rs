//! Error types.

use core::fmt;

/// Why a policy or a set of limits was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PolicyError {
    /// The number of free attempts is zero or above
    /// [`MAX_FREE_ATTEMPTS`](crate::MAX_FREE_ATTEMPTS).
    FreeAttemptsOutOfRange,
    /// The first delay is shorter than [`MIN_DELAY_MS`](crate::MIN_DELAY_MS),
    /// or the delay table is empty.
    DelayTooShort,
    /// A later delay is shorter than an earlier one.
    DelaysDecrease,
    /// A lockout or total limit would apply before the first delay.
    LockoutBeforeDelay,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FreeAttemptsOutOfRange => "number of free attempts out of range",
            Self::DelayTooShort => "first delay missing or too short",
            Self::DelaysDecrease => "delays decrease with more failures",
            Self::LockoutBeforeDelay => "lockout limit applies before the first delay",
        })
    }
}

impl core::error::Error for PolicyError {}

/// Why stored bytes could not be used.
///
/// None of these means "no failures so far". Pick a
/// [`Recovery`](crate::Recovery) explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecodeError {
    /// The input is not [`RECORD_LEN`](crate::RECORD_LEN) bytes long.
    WrongLength,
    /// Every byte is `0xFF`: erased flash. This is the normal content before
    /// the first write, but also what a power cut between erase and write
    /// leaves behind.
    Erased,
    /// The record does not start with the expected magic bytes.
    BadMagic,
    /// The checksum does not match: damaged or incompletely written.
    BadChecksum,
    /// The record is intact but written in a format this crate does not know.
    UnsupportedVersion(u8),
    /// The record is intact but holds another number of buckets.
    BucketCountMismatch {
        /// Number of buckets in the record.
        stored: u8,
    },
    /// The record is intact but sets bits that must be zero.
    InvalidField,
    /// The record is older than the caller's monotonic counter allows.
    RolledBack {
        /// Sequence number of the record.
        stored: u64,
        /// Smallest acceptable sequence number.
        minimum: u64,
    },
}

impl DecodeError {
    /// `true` for content that an interrupted write can leave behind.
    pub(crate) const fn is_damage(self) -> bool {
        matches!(self, Self::Erased | Self::BadMagic | Self::BadChecksum)
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLength => f.write_str("throttle record has the wrong length"),
            Self::Erased => f.write_str("throttle record is erased"),
            Self::BadMagic => f.write_str("throttle record has no valid magic"),
            Self::BadChecksum => f.write_str("throttle record checksum mismatch"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported throttle record version {version}")
            }
            Self::BucketCountMismatch { stored } => {
                write!(f, "throttle record holds {stored} buckets")
            }
            Self::InvalidField => f.write_str("throttle record has an invalid field"),
            Self::RolledBack { stored, minimum } => {
                write!(f, "throttle record rolled back: sequence {stored} below {minimum}")
            }
        }
    }
}

impl core::error::Error for DecodeError {}

/// Which limit caused a wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scope {
    /// The policy of the bucket.
    Bucket,
    /// The global policy over all buckets.
    Global,
}

/// Why attempts are locked until an administrative reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LockReason {
    /// Too many consecutive failures in the bucket.
    BucketLimit,
    /// Too many consecutive failures in all buckets together.
    GlobalLimit,
    /// The total number of failures reached its limit.
    TotalLimit,
    /// The throttle was started with
    /// [`Recovery::Locked`](crate::Recovery::Locked).
    Recovery,
}

/// The attempt must not take place. Do not check the credential.
///
/// A refusal changes nothing that has to be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Refusal {
    /// Too early.
    Wait {
        /// Time until an attempt is allowed, in milliseconds. Never zero.
        remaining_ms: u64,
        /// The limit that asks for the longer wait.
        scope: Scope,
    },
    /// Locked until an administrative reset.
    Locked(LockReason),
    /// The bucket index is not below the number of buckets.
    UnknownBucket,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wait { remaining_ms, .. } => {
                write!(f, "authentication refused for {remaining_ms} ms")
            }
            Self::Locked(_) => f.write_str("authentication locked until an administrative reset"),
            Self::UnknownBucket => f.write_str("unknown throttle bucket"),
        }
    }
}

impl core::error::Error for Refusal {}

/// The permit was issued before an administrative reset, or by a throttle
/// with more buckets. Nothing was changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StalePermit;

impl fmt::Display for StalePermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("authentication permit is no longer valid")
    }
}

impl core::error::Error for StalePermit {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::{String, ToString};
    use std::vec::Vec;

    #[test]
    fn messages_are_lowercase_and_nonempty() {
        let messages: Vec<String> = std::vec![
            PolicyError::FreeAttemptsOutOfRange.to_string(),
            PolicyError::DelayTooShort.to_string(),
            PolicyError::DelaysDecrease.to_string(),
            PolicyError::LockoutBeforeDelay.to_string(),
            DecodeError::WrongLength.to_string(),
            DecodeError::Erased.to_string(),
            DecodeError::BadMagic.to_string(),
            DecodeError::BadChecksum.to_string(),
            DecodeError::UnsupportedVersion(2).to_string(),
            DecodeError::BucketCountMismatch { stored: 3 }.to_string(),
            DecodeError::InvalidField.to_string(),
            DecodeError::RolledBack { stored: 1, minimum: 2 }.to_string(),
            Refusal::Wait { remaining_ms: 5, scope: Scope::Global }.to_string(),
            Refusal::Locked(LockReason::TotalLimit).to_string(),
            Refusal::UnknownBucket.to_string(),
            StalePermit.to_string(),
        ];
        for message in messages {
            assert!(!message.is_empty());
            assert_eq!(message, message.to_lowercase());
        }
    }

    #[test]
    fn only_interrupted_writes_count_as_damage() {
        assert!(DecodeError::Erased.is_damage());
        assert!(DecodeError::BadMagic.is_damage());
        assert!(DecodeError::BadChecksum.is_damage());
        assert!(!DecodeError::WrongLength.is_damage());
        assert!(!DecodeError::UnsupportedVersion(2).is_damage());
        assert!(!DecodeError::BucketCountMismatch { stored: 1 }.is_damage());
        assert!(!DecodeError::InvalidField.is_damage());
        assert!(!DecodeError::RolledBack { stored: 1, minimum: 2 }.is_damage());
    }
}
