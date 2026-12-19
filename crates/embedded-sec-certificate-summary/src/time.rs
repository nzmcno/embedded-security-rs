//! RFC 5280 time decoding to Unix seconds.
//!
//! Profile (RFC 5280 §4.1.2.5.1 and §4.1.2.5.2, paraphrased): UTCTime is
//! `YYMMDDHHMMSSZ`, where `YY >= 50` means `19YY` and `YY < 50` means `20YY`;
//! GeneralizedTime is `YYYYMMDDHHMMSSZ` without fractional seconds. Both are
//! in UTC ("Z"). Other forms are rejected.

use crate::der::{TAG_GENERALIZED_TIME, TAG_UTC_TIME};
use crate::Error;

const SECONDS_PER_DAY: i64 = 86_400;

/// Parses two ASCII decimal digits.
fn two_digits(bytes: &[u8], at: usize) -> Result<u32, Error> {
    let hi = *bytes.get(at).ok_or(Error::InvalidTime)?;
    let lo = *bytes
        .get(at.checked_add(1).ok_or(Error::InvalidTime)?)
        .ok_or(Error::InvalidTime)?;
    if !hi.is_ascii_digit() || !lo.is_ascii_digit() {
        return Err(Error::InvalidTime);
    }
    Ok(u32::from(hi - b'0') * 10 + u32::from(lo - b'0'))
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: i64, month: u32) -> u32 {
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

/// Days since 1970-01-01 for a proleptic Gregorian date.
///
/// Uses the well-known "days from civil" construction (eras of 400 years,
/// years starting in March) described by H. Hinnant, "chrono-Compatible
/// Low-Level Date Algorithms" (public domain); re-derived here, not copied.
/// Inputs are validated by the caller (`month` 1..=12, `day` 1..=31,
/// `year` 0..=9999), so intermediate values stay far from `i64` limits.
pub(crate) const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400; // [0, 399]
    let m = month as i64;
    let mp = (m + 9) % 12; // March = 0 … February = 11
    let doy = (153 * mp + 2) / 5 + day as i64 - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Converts validated calendar fields to Unix seconds.
fn to_unix(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Result<i64, Error> {
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(Error::InvalidTime);
    }
    let days = days_from_civil(year, month, day);
    let secs = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    days.checked_mul(SECONDS_PER_DAY)
        .and_then(|d| d.checked_add(secs))
        .ok_or(Error::InvalidTime)
}

/// Parses a UTCTime content (`YYMMDDHHMMSSZ`).
pub(crate) fn parse_utc_time(content: &[u8]) -> Result<i64, Error> {
    if content.len() != 13 || content.last() != Some(&b'Z') {
        return Err(Error::InvalidTime);
    }
    let yy = i64::from(two_digits(content, 0)?);
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    to_unix(
        year,
        two_digits(content, 2)?,
        two_digits(content, 4)?,
        two_digits(content, 6)?,
        two_digits(content, 8)?,
        two_digits(content, 10)?,
    )
}

/// Parses a GeneralizedTime content (`YYYYMMDDHHMMSSZ`).
pub(crate) fn parse_generalized_time(content: &[u8]) -> Result<i64, Error> {
    if content.len() != 15 || content.last() != Some(&b'Z') {
        return Err(Error::InvalidTime);
    }
    let year = i64::from(two_digits(content, 0)?) * 100 + i64::from(two_digits(content, 2)?);
    to_unix(
        year,
        two_digits(content, 4)?,
        two_digits(content, 6)?,
        two_digits(content, 8)?,
        two_digits(content, 10)?,
        two_digits(content, 12)?,
    )
}

/// Parses a `Time` CHOICE given its tag and content.
pub(crate) fn parse_time(tag: u8, content: &[u8]) -> Result<i64, Error> {
    match tag {
        TAG_UTC_TIME => parse_utc_time(content),
        TAG_GENERALIZED_TIME => parse_generalized_time(content),
        found => Err(Error::UnexpectedTag {
            expected: TAG_UTC_TIME,
            found,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_is_zero() {
        // Derivation in days_from_civil docs: 1970-03-01 era arithmetic gives 0
        // for 1970-01-01.
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(parse_generalized_time(b"19700101000000Z"), Ok(0));
    }

    #[test]
    fn year_2000() {
        // 1970..2000 = 30 years, 7 leap years (72,76,80,84,88,92,96):
        // 30*365 + 7 = 10957 days; 10957 * 86400 = 946_684_800.
        assert_eq!(parse_utc_time(b"000101000000Z"), Ok(946_684_800));
        assert_eq!(parse_generalized_time(b"20000101000000Z"), Ok(946_684_800));
    }

    #[test]
    fn utc_time_pivot() {
        // YY=50 → 1950. 1950..1970 = 20 years, 5 leap years (52,56,60,64,68):
        // 7305 days → -631_152_000 seconds.
        assert_eq!(parse_utc_time(b"500101000000Z"), Ok(-631_152_000));
        // YY=49 → 2049-12-31T23:59:59Z, one second before 2050-01-01.
        // 1970..2050 = 80 years, 20 leap years (72..=2048 step 4; 2000 is leap):
        // 80*365 + 20 = 29220 days → 2_524_608_000 s; minus 1.
        assert_eq!(parse_utc_time(b"491231235959Z"), Ok(2_524_607_999));
    }

    #[test]
    fn leap_day_validation() {
        assert!(parse_generalized_time(b"20240229000000Z").is_ok());
        assert_eq!(parse_generalized_time(b"20230229000000Z"), Err(Error::InvalidTime));
        assert!(parse_generalized_time(b"20000229000000Z").is_ok());
        assert_eq!(parse_generalized_time(b"21000229000000Z"), Err(Error::InvalidTime));
    }

    #[test]
    fn rejects_bad_forms() {
        assert_eq!(parse_utc_time(b""), Err(Error::InvalidTime));
        assert_eq!(parse_utc_time(b"0001010000Z"), Err(Error::InvalidTime));
        assert_eq!(parse_utc_time(b"000101000000+"), Err(Error::InvalidTime));
        assert_eq!(parse_utc_time(b"0001010000a0Z"), Err(Error::InvalidTime));
        assert_eq!(parse_utc_time(b"001301000000Z"), Err(Error::InvalidTime));
        assert_eq!(parse_utc_time(b"000100000000Z"), Err(Error::InvalidTime));
        assert_eq!(parse_utc_time(b"000101240000Z"), Err(Error::InvalidTime));
        assert_eq!(parse_utc_time(b"000101006000Z"), Err(Error::InvalidTime));
        assert_eq!(parse_utc_time(b"000101000060Z"), Err(Error::InvalidTime));
        assert_eq!(parse_generalized_time(b"20000101000000.5Z"), Err(Error::InvalidTime));
        assert_eq!(
            parse_time(0x04, b"000101000000Z"),
            Err(Error::UnexpectedTag { expected: TAG_UTC_TIME, found: 0x04 })
        );
    }

    #[test]
    fn max_generalized_time() {
        assert!(parse_generalized_time(b"99991231235959Z").is_ok());
        assert!(parse_generalized_time(b"00000101000000Z").is_ok());
    }
}
