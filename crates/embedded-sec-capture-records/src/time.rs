//! Capture timestamps.

use crate::Error;

const NANOS_PER_SEC: u32 = 1_000_000_000;
const NANOS_PER_MICRO: u32 = 1_000;
const MICROS_PER_SEC: u64 = 1_000_000;

/// A capture timestamp: seconds since the Unix epoch (UTC) plus nanoseconds.
///
/// Seconds are 32-bit unsigned to match the classic pcap record header, which
/// covers 1970-01-01 to 2106-02-07. The caller supplies time; this crate never
/// reads a clock. On devices without a real-time clock a monotonic time since
/// boot may be used instead; document that in the exported file's context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Timestamp {
    secs: u32,
    nanos: u32,
}

impl Timestamp {
    /// The epoch, `0.000000000`.
    pub const ZERO: Self = Self { secs: 0, nanos: 0 };

    /// Creates a timestamp from whole seconds and nanoseconds.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSubsecond`] if `nanos >= 1_000_000_000`.
    pub const fn new(secs: u32, nanos: u32) -> Result<Self, Error> {
        if nanos >= NANOS_PER_SEC {
            return Err(Error::InvalidSubsecond);
        }
        Ok(Self { secs, nanos })
    }

    /// Creates a timestamp from microseconds since the epoch.
    ///
    /// # Errors
    ///
    /// [`Error::LengthOverflow`] if the seconds part exceeds `u32::MAX`.
    pub const fn from_unix_micros(micros: u64) -> Result<Self, Error> {
        let secs = micros / MICROS_PER_SEC;
        if secs > u32::MAX as u64 {
            return Err(Error::LengthOverflow);
        }
        // Remainder < 1_000_000, so the product is < 1e9 and fits u32.
        let sub_micros = (micros % MICROS_PER_SEC) as u32;
        Ok(Self {
            secs: secs as u32,
            nanos: sub_micros * NANOS_PER_MICRO,
        })
    }

    /// Creates a timestamp from nanoseconds since the epoch.
    ///
    /// # Errors
    ///
    /// [`Error::LengthOverflow`] if the seconds part exceeds `u32::MAX`.
    pub const fn from_unix_nanos(nanos: u64) -> Result<Self, Error> {
        let per_sec = NANOS_PER_SEC as u64;
        let secs = nanos / per_sec;
        if secs > u32::MAX as u64 {
            return Err(Error::LengthOverflow);
        }
        Ok(Self {
            secs: secs as u32,
            nanos: (nanos % per_sec) as u32,
        })
    }

    /// Whole seconds since the epoch.
    #[must_use]
    pub const fn secs(&self) -> u32 {
        self.secs
    }

    /// Nanoseconds within the second (`0..1_000_000_000`).
    #[must_use]
    pub const fn subsec_nanos(&self) -> u32 {
        self.nanos
    }

    /// Microseconds within the second (`0..1_000_000`), truncated.
    #[must_use]
    pub const fn subsec_micros(&self) -> u32 {
        self.nanos / NANOS_PER_MICRO
    }

    /// Total nanoseconds since the epoch. Cannot overflow:
    /// `u32::MAX * 1e9 + 999_999_999 < u64::MAX`.
    #[must_use]
    pub const fn as_unix_nanos(&self) -> u64 {
        self.secs as u64 * NANOS_PER_SEC as u64 + self.nanos as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_bounds() {
        assert!(Timestamp::new(0, 999_999_999).is_ok());
        assert_eq!(Timestamp::new(0, 1_000_000_000), Err(Error::InvalidSubsecond));
        assert!(Timestamp::new(u32::MAX, 0).is_ok());
    }

    #[test]
    fn from_micros_splits() {
        // 1_500_000 us = 1 s + 500_000 us = 1 s + 500_000_000 ns.
        let t = Timestamp::from_unix_micros(1_500_000).unwrap();
        assert_eq!(t.secs(), 1);
        assert_eq!(t.subsec_nanos(), 500_000_000);
        assert_eq!(t.subsec_micros(), 500_000);
    }

    #[test]
    fn from_micros_overflow() {
        let max_ok = (u32::MAX as u64) * 1_000_000 + 999_999;
        assert!(Timestamp::from_unix_micros(max_ok).is_ok());
        assert_eq!(Timestamp::from_unix_micros(max_ok + 1), Err(Error::LengthOverflow));
        assert_eq!(Timestamp::from_unix_micros(u64::MAX), Err(Error::LengthOverflow));
    }

    #[test]
    fn from_nanos_round_trip() {
        let n = 1_234_567_890_123u64;
        let t = Timestamp::from_unix_nanos(n).unwrap();
        assert_eq!(t.secs(), 1_234);
        assert_eq!(t.subsec_nanos(), 567_890_123);
        assert_eq!(t.as_unix_nanos(), n);
        assert_eq!(Timestamp::from_unix_nanos(u64::MAX), Err(Error::LengthOverflow));
    }

    #[test]
    fn max_total_nanos_no_overflow() {
        let t = Timestamp::new(u32::MAX, 999_999_999).unwrap();
        assert_eq!(t.as_unix_nanos(), u32::MAX as u64 * 1_000_000_000 + 999_999_999);
    }

    #[test]
    fn ordering_is_chronological() {
        let a = Timestamp::new(1, 999_999_999).unwrap();
        let b = Timestamp::new(2, 0).unwrap();
        assert!(a < b);
    }
}
