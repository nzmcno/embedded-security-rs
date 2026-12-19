//! RFC 3339 timestamp subset (as profiled by RFC 5424 §6.2.3) and civil-date
//! arithmetic.

use crate::ParseError;

/// A validated calendar date-time with a numeric UTC offset.
///
/// Produced by [`parse_rfc3339`]. Fields are already range-checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DateTime {
    /// Year `0..=9999`.
    pub year: u16,
    /// Month `1..=12`.
    pub month: u8,
    /// Day `1..=31`, valid for the month and year.
    pub day: u8,
    /// Hour `0..=23`.
    pub hour: u8,
    /// Minute `0..=59`.
    pub minute: u8,
    /// Second `0..=59` (leap second `60` is rejected; RFC 5424 §6.2.3).
    pub second: u8,
    /// Fractional second in nanoseconds (`0..=999_999_999`).
    pub nanosecond: u32,
    /// Offset from UTC in minutes (`-1439..=1439`); `Z` is `0`.
    pub offset_minutes: i16,
}

impl DateTime {
    /// Seconds since 1970-01-01T00:00:00Z (UTC), fractional part discarded.
    ///
    /// Uses [`days_from_civil`]; cannot overflow for any field values that fit
    /// the field types.
    #[must_use]
    pub fn unix_seconds(&self) -> i64 {
        let days = days_from_civil(i32::from(self.year), self.month, self.day);
        let secs_of_day =
            i64::from(self.hour) * 3600 + i64::from(self.minute) * 60 + i64::from(self.second);
        days * 86_400 + secs_of_day - i64::from(self.offset_minutes) * 60
    }
}

/// A validated RFC 5424 timestamp: the original text plus the parsed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Timestamp<'a> {
    /// The timestamp exactly as it appears in the line.
    pub text: &'a [u8],
    /// The parsed value.
    pub datetime: DateTime,
}

/// Time information attached to a [`crate::NormalizedRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecordTime<'a> {
    /// Absolute wall-clock time with a known offset.
    Absolute {
        /// Original text.
        text: &'a [u8],
        /// Parsed value.
        datetime: DateTime,
    },
    /// Milliseconds since boot (ESP-IDF default timestamp source).
    Uptime {
        /// Original text (digits only).
        text: &'a [u8],
        /// Milliseconds since boot.
        millis: u64,
    },
    /// Time text that could not be converted (no year, no zone, unknown form).
    Unparsed {
        /// Original text.
        text: &'a [u8],
    },
}

impl<'a> RecordTime<'a> {
    /// Original text.
    #[must_use]
    pub const fn text(&self) -> &'a [u8] {
        match self {
            Self::Absolute { text, .. } | Self::Uptime { text, .. } | Self::Unparsed { text } => {
                *text
            }
        }
    }

    /// Unix seconds for [`RecordTime::Absolute`]; `None` otherwise.
    #[must_use]
    pub fn unix_seconds(&self) -> Option<i64> {
        match self {
            Self::Absolute { datetime, .. } => Some(datetime.unix_seconds()),
            Self::Uptime { .. } | Self::Unparsed { .. } => None,
        }
    }
}

/// Days since 1970-01-01 of the proleptic Gregorian date `year-month-day`.
///
/// Implementation of Howard Hinnant's `days_from_civil` algorithm, which its
/// author placed in the public domain:
/// <http://howardhinnant.github.io/date_algorithms.html#days_from_civil>.
/// Month and day are not validated here (out-of-range values extrapolate);
/// [`parse_rfc3339`] validates them before calling. All intermediate values fit
/// in `i64` for every `i32` year and `u8` month/day.
#[must_use]
pub const fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let m = month as i64;
    let d = day as i64;
    // Shift the year so that it starts in March; February becomes the last month.
    let y = year as i64 - if m <= 2 { 1 } else { 0 };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 }; // March = 0
    let doy = (153 * mp + 2) / 5 + d - 1; // [0, 365] for valid input
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Gregorian leap-year rule.
pub(crate) const fn is_leap_year(year: u16) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Number of days in `month` (1..=12) of `year`; 0 for an invalid month.
pub(crate) const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parses `len` ASCII digits at `start`; `None` if out of range or non-digit.
/// `len` must be at most 9 so the value fits in `u32`.
pub(crate) fn parse_digits(text: &[u8], start: usize, len: usize) -> Option<u32> {
    if len == 0 || len > 9 {
        return None;
    }
    let end = start.checked_add(len)?;
    let digits = text.get(start..end)?;
    let mut value: u32 = 0;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(b - b'0');
    }
    Some(value)
}

fn digits_u8(text: &[u8], start: usize, len: usize) -> Option<u8> {
    parse_digits(text, start, len).and_then(|v| u8::try_from(v).ok())
}

/// Parses the RFC 3339 profile used by RFC 5424 §6.2.3:
/// `YYYY-MM-DDTHH:MM:SS[.F{1,9}](Z|+HH:MM|-HH:MM)`.
///
/// - `T` and `Z` must be uppercase (RFC 5424 §6.2.3).
/// - 1 to 9 fraction digits are accepted (RFC 5424 allows at most 6; 9 is
///   accepted for logfmt producers that emit nanoseconds).
///   [`crate::parse_rfc5424`] additionally enforces the 6-digit maximum.
/// - The day is validated against the month and the Gregorian leap rule.
/// - A leap second (`60`) is rejected.
///
/// # Errors
///
/// [`ParseError::InvalidTimestamp`] for any deviation.
pub fn parse_rfc3339(text: &[u8]) -> Result<DateTime, ParseError> {
    parse_rfc3339_inner(text).ok_or(ParseError::InvalidTimestamp)
}

fn parse_rfc3339_inner(text: &[u8]) -> Option<DateTime> {
    let at = |i: usize| text.get(i).copied();
    let year = u16::try_from(parse_digits(text, 0, 4)?).ok()?;
    if at(4)? != b'-' || at(7)? != b'-' || at(10)? != b'T' || at(13)? != b':' || at(16)? != b':' {
        return None;
    }
    let month = digits_u8(text, 5, 2)?;
    let day = digits_u8(text, 8, 2)?;
    let hour = digits_u8(text, 11, 2)?;
    let minute = digits_u8(text, 14, 2)?;
    let second = digits_u8(text, 17, 2)?;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut pos = 19usize;
    let mut nanosecond = 0u32;
    if at(pos) == Some(b'.') {
        pos += 1;
        let digits = text
            .get(pos..)?
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits == 0 || digits > 9 {
            return None;
        }
        let fraction = parse_digits(text, pos, digits)?;
        // Scale to nanoseconds: multiply by 10^(9 - digits); result <= 999_999_999.
        let mut scale = 1u32;
        for _ in digits..9 {
            scale *= 10;
        }
        nanosecond = fraction * scale;
        pos += digits;
    }

    let offset_minutes: i16 = match at(pos)? {
        b'Z' => {
            pos += 1;
            0
        }
        sign @ (b'+' | b'-') => {
            let oh = digits_u8(text, pos + 1, 2)?;
            if at(pos + 3)? != b':' {
                return None;
            }
            let om = digits_u8(text, pos + 4, 2)?;
            if oh > 23 || om > 59 {
                return None;
            }
            pos += 6;
            let magnitude = i16::from(oh) * 60 + i16::from(om);
            if sign == b'-' {
                -magnitude
            } else {
                magnitude
            }
        }
        _ => return None,
    };
    if pos != text.len() {
        return None;
    }
    Some(DateTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanosecond,
        offset_minutes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_from_civil_known_values() {
        // Epoch is day 0.
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(1969, 12, 31), -1);
        // 2000-01-01: 30 years * 365 + 7 leap days (72,76,80,84,88,92,96) = 10957.
        assert_eq!(days_from_civil(2000, 1, 1), 10_957);
        // 2000-03-01 = 10957 + 31 (Jan) + 29 (Feb 2000 is a leap month) = 11017.
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        // Extreme inputs must not overflow.
        let _ = days_from_civil(i32::MIN, 0, 0);
        let _ = days_from_civil(i32::MAX, u8::MAX, u8::MAX);
    }

    #[test]
    fn leap_years() {
        assert!(is_leap_year(2000));
        assert!(is_leap_year(2024));
        assert!(!is_leap_year(1900));
        assert!(!is_leap_year(2023));
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2023, 2), 28);
        assert_eq!(days_in_month(2023, 13), 0);
    }

    #[test]
    fn rfc5424_example_1_timestamp() {
        // 2003-10-11T22:14:15.003Z, hand derivation:
        // days(1970..2003) = 33*365 + 8 leap days (1972..2000) = 12053;
        // day-of-year(Oct 11) = 273 (Jan..Sep) + 10 = 283 -> 12336 days;
        // 12336*86400 + 22*3600 + 14*60 + 15 = 1_065_910_455.
        let dt = parse_rfc3339(b"2003-10-11T22:14:15.003Z").unwrap();
        assert_eq!(dt.nanosecond, 3_000_000);
        assert_eq!(dt.offset_minutes, 0);
        assert_eq!(dt.unix_seconds(), 1_065_910_455);
    }

    #[test]
    fn rfc5424_example_2_offset() {
        // 2003-08-24T05:14:15.000003-07:00 == 2003-08-24T12:14:15Z.
        // days = 12053 + 212 (Jan..Jul) + 23 = 12288;
        // 12288*86400 + 12*3600 + 14*60 + 15 = 1_061_727_255.
        let dt = parse_rfc3339(b"2003-08-24T05:14:15.000003-07:00").unwrap();
        assert_eq!(dt.nanosecond, 3_000);
        assert_eq!(dt.offset_minutes, -420);
        assert_eq!(dt.unix_seconds(), 1_061_727_255);
    }

    #[test]
    fn epoch_and_nanoseconds() {
        let dt = parse_rfc3339(b"1970-01-01T00:00:00Z").unwrap();
        assert_eq!(dt.unix_seconds(), 0);
        let dt = parse_rfc3339(b"1970-01-01T00:00:00.123456789+00:00").unwrap();
        assert_eq!(dt.nanosecond, 123_456_789);
        // +01:00 means local time is ahead of UTC: 01:00+01:00 is the epoch.
        let dt = parse_rfc3339(b"1970-01-01T01:00:00+01:00").unwrap();
        assert_eq!(dt.unix_seconds(), 0);
    }

    #[test]
    fn leap_day_validation() {
        assert!(parse_rfc3339(b"2024-02-29T12:00:00Z").is_ok());
        assert!(parse_rfc3339(b"2000-02-29T12:00:00Z").is_ok());
        assert!(parse_rfc3339(b"2023-02-29T12:00:00Z").is_err());
        assert!(parse_rfc3339(b"1900-02-29T12:00:00Z").is_err());
        assert!(parse_rfc3339(b"2023-04-31T12:00:00Z").is_err());
    }

    #[test]
    fn rejects_malformed() {
        let bad: &[&[u8]] = &[
            b"",
            b"2003-10-11",
            b"2003-10-11T22:14:15",          // no offset
            b"2003-10-11t22:14:15Z",         // lowercase t
            b"2003-10-11T22:14:15z",         // lowercase z
            b"2003-10-11T24:00:00Z",         // hour 24
            b"2003-10-11T23:60:00Z",         // minute 60
            b"2003-10-11T23:59:60Z",         // leap second
            b"2003-13-11T22:14:15Z",         // month 13
            b"2003-00-11T22:14:15Z",         // month 0
            b"2003-10-00T22:14:15Z",         // day 0
            b"2003-10-11T22:14:15.Z",        // empty fraction
            b"2003-10-11T22:14:15.0123456789Z", // 10 fraction digits
            b"2003-10-11T22:14:15+24:00",    // offset hour 24
            b"2003-10-11T22:14:15+07:60",    // offset minute 60
            b"2003-10-11T22:14:15+0700",     // missing colon
            b"2003-10-11T22:14:15Z ",        // trailing byte
            b"+003-10-11T22:14:15Z",         // sign in year
            b"2003-10-11T22:14:1",           // truncated
        ];
        for input in bad {
            assert_eq!(parse_rfc3339(input), Err(ParseError::InvalidTimestamp), "{input:?}");
        }
    }

    #[test]
    fn record_time_accessors() {
        let dt = parse_rfc3339(b"1970-01-01T00:00:10Z").unwrap();
        let t = RecordTime::Absolute {
            text: b"x",
            datetime: dt,
        };
        assert_eq!(t.unix_seconds(), Some(10));
        assert_eq!(t.text(), b"x");
        let u = RecordTime::Uptime {
            text: b"5",
            millis: 5,
        };
        assert_eq!(u.unix_seconds(), None);
    }
}
