//! RFC 3339 UTC formatting of caller-supplied Unix timestamps.
//!
//! The library never reads a clock. Dates are computed with Howard Hinnant's
//! `civil_from_days` algorithm ("chrono-Compatible Low-Level Date
//! Algorithms", <http://howardhinnant.github.io/date_algorithms.html>,
//! placed in the public domain by its author), re-implemented here in Rust
//! with unsigned arithmetic because only non-negative day counts occur.

use core::fmt;

use crate::Error;

/// Largest supported timestamp: 9999-12-31T23:59:59Z (four-digit years only,
/// as required by RFC 3339 §5.6 `date-fullyear = 4DIGIT`).
pub const MAX_UNIX_SECONDS: u64 = 253_402_300_799;

const SECONDS_PER_DAY: u64 = 86_400;

/// A validated Unix timestamp (seconds since 1970-01-01T00:00:00Z, ignoring
/// leap seconds) whose `Display` is RFC 3339 UTC, e.g. `2027-01-01T00:00:00Z`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Rfc3339(u64);

/// Broken-down UTC date and time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DateTime {
    /// Year, 1970..=9999.
    pub year: u16,
    /// Month, 1..=12.
    pub month: u8,
    /// Day of month, 1..=31.
    pub day: u8,
    /// Hour, 0..=23.
    pub hour: u8,
    /// Minute, 0..=59.
    pub minute: u8,
    /// Second, 0..=59.
    pub second: u8,
}

impl Rfc3339 {
    /// Validates `unix_seconds`.
    ///
    /// # Errors
    ///
    /// [`Error::TimestampOutOfRange`] above [`MAX_UNIX_SECONDS`].
    pub const fn new(unix_seconds: u64) -> Result<Self, Error> {
        if unix_seconds > MAX_UNIX_SECONDS {
            return Err(Error::TimestampOutOfRange);
        }
        Ok(Self(unix_seconds))
    }

    /// The Unix timestamp.
    #[must_use]
    pub const fn unix_seconds(self) -> u64 {
        self.0
    }

    /// Broken-down UTC date and time.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn to_date_time(self) -> DateTime {
        let days = self.0 / SECONDS_PER_DAY;
        let secs = self.0 % SECONDS_PER_DAY;
        let (year, month, day) = civil_from_days(days);
        // Ranges: year <= 9999 (MAX_UNIX_SECONDS), month 1..=12, day 1..=31,
        // hour < 24, minute < 60, second < 60, so the narrowing casts below
        // cannot truncate.
        DateTime {
            year: year as u16,
            month: month as u8,
            day: day as u8,
            hour: (secs / 3_600) as u8,
            minute: (secs % 3_600 / 60) as u8,
            second: (secs % 60) as u8,
        }
    }
}

impl fmt::Display for Rfc3339 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let t = self.to_date_time();
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            t.year, t.month, t.day, t.hour, t.minute, t.second
        )
    }
}

/// Howard Hinnant's `civil_from_days` for `days >= 0` since 1970-01-01.
///
/// Returns `(year, month, day)`. With `days <= MAX_UNIX_SECONDS / 86400 =
/// 2_932_896` every intermediate value stays far below `u64::MAX`, and each
/// subtraction is non-negative by the algorithm's construction (ranges noted
/// per line, as in the original).
const fn civil_from_days(days: u64) -> (u64, u64, u64) {
    // Shift the epoch to 0000-03-01 so leap days fall at the end of the year.
    let z = days + 719_468;
    let era = z / 146_097; // 400-year eras
    let doe = z - era * 146_097; // day of era        [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // day of year [0, 365]
    let mp = (5 * doy + 2) / 153; // March-based month [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; //            [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; //   [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    fn fmt(secs: u64) -> std::string::String {
        Rfc3339::new(secs).unwrap().to_string()
    }

    // Expected values derived by hand (days since epoch × 86400) and
    // cross-checked during authoring with `date -u -r <secs>` (POSIX "seconds
    // since the Epoch", IEEE Std 1003.1 Base Definitions §4.16).
    #[test]
    fn known_answers() {
        assert_eq!(fmt(0), "1970-01-01T00:00:00Z");
        assert_eq!(fmt(86_399), "1970-01-01T23:59:59Z");
        // 1972-02-29: 2 * 365 + 31 + 28 = 789 days → 68_169_600 s.
        assert_eq!(fmt(68_169_600), "1972-02-29T00:00:00Z");
        // 2000-02-29: 30 * 365 + 7 leap days = 10_957 days to 2000-01-01,
        // + 59 = 11_016 days → 951_782_400 s (2000 is a leap year).
        assert_eq!(fmt(951_782_400), "2000-02-29T00:00:00Z");
        // 2024-02-29T12:00: 54 * 365 + 13 = 19_723 days to 2024-01-01,
        // + 59 = 19_782 days → 1_709_164_800 s, + 43_200.
        assert_eq!(fmt(1_709_208_000), "2024-02-29T12:00:00Z");
        // 2027-01-01: 57 * 365 + 14 = 20_819 days → 1_798_761_600 s.
        assert_eq!(fmt(1_798_761_600), "2027-01-01T00:00:00Z");
        // 2100-03-01: 130 * 365 + 32 = 47_482 days to 2100-01-01, + 31 + 28
        // (2100 is not a leap year) = 47_541 days → 4_107_542_400 s.
        assert_eq!(fmt(4_107_542_400), "2100-03-01T00:00:00Z");
        // 10000-01-01T00:00:00Z is 253_402_300_800 s.
        assert_eq!(fmt(MAX_UNIX_SECONDS), "9999-12-31T23:59:59Z");
    }

    #[test]
    fn out_of_range() {
        assert_eq!(
            Rfc3339::new(MAX_UNIX_SECONDS + 1),
            Err(Error::TimestampOutOfRange)
        );
        assert_eq!(Rfc3339::new(u64::MAX), Err(Error::TimestampOutOfRange));
    }

    #[test]
    fn broken_down_fields() {
        let t = Rfc3339::new(1_709_208_000 + 3_661).unwrap().to_date_time();
        assert_eq!(
            t,
            DateTime {
                year: 2024,
                month: 2,
                day: 29,
                hour: 13,
                minute: 1,
                second: 1
            }
        );
    }

    #[test]
    fn days_are_monotonic_and_valid() {
        // Walk every day boundary for ~4 centuries in 1-day steps would be
        // slow in debug; sample every 7th day across the full range instead.
        let mut prev = (0u64, 0u64, 0u64);
        let mut day = 0u64;
        while day <= MAX_UNIX_SECONDS / SECONDS_PER_DAY {
            let cur = civil_from_days(day);
            assert!((1..=12).contains(&cur.1));
            assert!((1..=31).contains(&cur.2));
            assert!(cur > prev);
            prev = cur;
            day += 7;
        }
    }
}
