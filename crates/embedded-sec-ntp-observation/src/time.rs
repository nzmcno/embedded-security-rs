//! NTP fixed-point time formats (RFC 5905 §6) and overflow-safe arithmetic.
//!
//! - [`Timestamp`]: 64-bit unsigned 32.32 seconds since the start of the
//!   current NTP era. Era 0 began 1900-01-01T00:00:00Z; era 1 begins
//!   2036-02-07T06:28:16Z. The era number is not on the wire, so callers
//!   supply it (or a reference Unix time) for absolute conversions.
//! - [`ShortFormat`]: unsigned 16.16 seconds (root delay, root dispersion).
//! - [`SignedFixed`]: signed 32.32 seconds for differences (offset, delay).
//!
//! Differences between timestamps are computed modulo 2^64 and interpreted
//! as two's-complement (RFC 5905 §6): correct whenever the true difference
//! is within ±2^31 s (about 68 years), independent of era boundaries.

/// Seconds from the NTP era 0 epoch (1900-01-01) to the Unix epoch
/// (1970-01-01), RFC 5905 §6 (70 years including 17 leap days).
pub const NTP_UNIX_OFFSET_S: i64 = 2_208_988_800;

const ERA_SECONDS: i128 = 1 << 32;

/// 64-bit NTP timestamp (32-bit seconds, 32-bit fraction).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Timestamp(pub u64);

impl Timestamp {
    /// The zero timestamp (RFC 5905 uses it to mean "unknown/invalid").
    pub const ZERO: Self = Self(0);

    /// Builds a timestamp from seconds and fraction (units of 2^-32 s).
    pub const fn from_parts(seconds: u32, fraction: u32) -> Self {
        Self(((seconds as u64) << 32) | fraction as u64)
    }

    /// Whole seconds within the era.
    pub const fn seconds(self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// Fraction in units of 2^-32 s.
    pub const fn fraction(self) -> u32 {
        (self.0 & 0xFFFF_FFFF) as u32
    }

    /// `true` for the all-zero timestamp.
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// `self - earlier` modulo 2^64, as signed 32.32 seconds.
    pub const fn wrapping_diff(self, earlier: Self) -> SignedFixed {
        SignedFixed(self.0.wrapping_sub(earlier.0) as i64)
    }

    /// Unix seconds (floor) of this timestamp in NTP era `era`.
    /// Returns `None` only if the result does not fit `i64`.
    pub fn to_unix_seconds(self, era: i32) -> Option<i64> {
        let ntp = i128::from(era) * ERA_SECONDS + i128::from(self.seconds());
        i64::try_from(ntp - i128::from(NTP_UNIX_OFFSET_S)).ok()
    }

    /// Unix seconds (floor) choosing the era that places this timestamp
    /// closest to `reference_unix_s` (e.g. the build date or an RTC value).
    /// Correct when the true time is within ±2^31 s of the reference.
    /// Saturates at `i64::MIN`/`i64::MAX`.
    pub fn to_unix_seconds_near(self, reference_unix_s: i64) -> i64 {
        let ref_ntp = i128::from(reference_unix_s) + i128::from(NTP_UNIX_OFFSET_S);
        let secs = i128::from(self.seconds());
        let era = (ref_ntp - secs + (ERA_SECONDS / 2)).div_euclid(ERA_SECONDS);
        let unix = era * ERA_SECONDS + secs - i128::from(NTP_UNIX_OFFSET_S);
        saturate_i64(unix)
    }
}

/// Unsigned 16.16 NTP short format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ShortFormat(pub u32);

impl ShortFormat {
    /// Whole seconds.
    pub const fn seconds(self) -> u16 {
        (self.0 >> 16) as u16
    }

    /// Fraction in units of 2^-16 s.
    pub const fn fraction(self) -> u16 {
        (self.0 & 0xFFFF) as u16
    }

    /// Value in microseconds (floor). Cannot overflow: at most
    /// (2^32 - 1) * 10^6 / 2^16 < 2^37.
    pub const fn to_micros(self) -> u64 {
        ((self.0 as u64) * 1_000_000) >> 16
    }
}

/// Signed 32.32 seconds (offsets and delays).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SignedFixed(pub i64);

impl SignedFixed {
    /// Builds a value from whole milliseconds (saturating).
    pub fn from_millis(ms: i64) -> Self {
        Self(saturate_i64((i128::from(ms) << 32) / 1000))
    }

    /// Value in nanoseconds, rounded toward negative infinity.
    pub fn to_nanos(self) -> i128 {
        (i128::from(self.0) * 1_000_000_000) >> 32
    }

    /// Value in milliseconds, rounded toward negative infinity. Always fits
    /// (|x| ≤ 2^31 s).
    pub fn to_millis(self) -> i64 {
        saturate_i64((i128::from(self.0) * 1000) >> 32)
    }

    /// Absolute value in milliseconds (rounded toward zero).
    pub fn abs_millis(self) -> u64 {
        let ms = (i128::from(self.0).abs() * 1000) >> 32;
        u64::try_from(ms).unwrap_or(u64::MAX)
    }

    /// `true` if negative.
    pub fn is_negative(self) -> bool {
        self.0 < 0
    }
}

pub(crate) fn saturate_i64(v: i128) -> i64 {
    i64::try_from(v).unwrap_or(if v < 0 { i64::MIN } else { i64::MAX })
}

/// Offset and round-trip delay of one client/server exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Measurement {
    /// θ = ((T2 − T1) + (T3 − T4)) / 2 (RFC 5905 §8). Positive means the
    /// server clock is ahead of the client clock.
    pub offset: SignedFixed,
    /// δ = (T4 − T1) − (T3 − T2) (RFC 5905 §8).
    pub delay: SignedFixed,
    /// `true` if `delay` did not fit 64 bits and was saturated.
    pub delay_saturated: bool,
}

/// Computes offset and delay from the four exchange timestamps:
/// T1 client transmit, T2 server receive, T3 server transmit, T4 client
/// receive. Each difference uses [`Timestamp::wrapping_diff`]; the sums are
/// done in `i128`, so the only possible loss is saturating an impossible
/// delay (flagged by `delay_saturated`). The offset always fits: it is half
/// of a sum of two `i64` values. Division truncates toward zero.
pub fn compute_measurement(t1: Timestamp, t2: Timestamp, t3: Timestamp, t4: Timestamp) -> Measurement {
    let a = i128::from(t2.wrapping_diff(t1).0);
    let b = i128::from(t3.wrapping_diff(t4).0);
    let c = i128::from(t4.wrapping_diff(t1).0);
    let d = i128::from(t3.wrapping_diff(t2).0);
    let offset = saturate_i64((a + b) / 2);
    let delay_wide = c - d;
    let delay = saturate_i64(delay_wide);
    Measurement {
        offset: SignedFixed(offset),
        delay: SignedFixed(delay),
        delay_saturated: i128::from(delay) != delay_wide,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_round_trip() {
        let t = Timestamp::from_parts(0xE7B0_0001, 0x8000_0000);
        assert_eq!(t.0, 0xE7B0_0001_8000_0000);
        assert_eq!(t.seconds(), 0xE7B0_0001);
        assert_eq!(t.fraction(), 0x8000_0000);
        assert!(Timestamp::ZERO.is_zero());
    }

    #[test]
    fn unix_conversion_known_answers() {
        // RFC 5905 §6: Unix epoch is NTP era 0 second 2 208 988 800.
        assert_eq!(Timestamp::from_parts(2_208_988_800, 0).to_unix_seconds(0), Some(0));
        // Era 1 starts at NTP second 2^32 => Unix 4 294 967 296 - 2 208 988 800.
        assert_eq!(Timestamp::from_parts(0, 0).to_unix_seconds(1), Some(2_085_978_496));
        // Era -1 is representable too.
        assert_eq!(
            Timestamp::from_parts(0, 0).to_unix_seconds(-1),
            Some(-4_294_967_296 - 2_208_988_800)
        );
        assert!(Timestamp::from_parts(0, 0).to_unix_seconds(i32::MAX).is_some());
    }

    #[test]
    fn era_is_chosen_near_reference() {
        // Timestamp second 0 near 2036-02-07 => era 1.
        assert_eq!(Timestamp::ZERO.to_unix_seconds_near(2_085_978_496), 2_085_978_496);
        // Second 0 is 1900-01-01 (Unix -2 208 988 800) or 2036-02-07
        // (Unix 2 085 978 496); from a 1970 reference 2036 is closer.
        assert_eq!(Timestamp::ZERO.to_unix_seconds_near(0), 2_085_978_496);
        // From a 1950 reference (Unix -631 152 000) 1900 is closer.
        assert_eq!(Timestamp::ZERO.to_unix_seconds_near(-631_152_000), -2_208_988_800);
        assert_eq!(Timestamp::from_parts(2_208_988_800, 0).to_unix_seconds_near(0), 0);
        // Late era-0 timestamp seen shortly after the 2036 rollover stays in era 0.
        let late = Timestamp::from_parts(u32::MAX, 0);
        assert_eq!(late.to_unix_seconds_near(2_085_978_496), 2_085_978_495);
        // Extreme references saturate instead of overflowing.
        let _ = Timestamp::ZERO.to_unix_seconds_near(i64::MAX);
        let _ = Timestamp::ZERO.to_unix_seconds_near(i64::MIN);
    }

    #[test]
    fn short_format() {
        let s = ShortFormat(0x0001_8000); // 1.5 s
        assert_eq!(s.seconds(), 1);
        assert_eq!(s.fraction(), 0x8000);
        assert_eq!(s.to_micros(), 1_500_000);
        assert_eq!(ShortFormat(u32::MAX).to_micros(), (u64::from(u32::MAX) * 1_000_000) >> 16);
    }

    #[test]
    fn signed_fixed_conversions() {
        let q = SignedFixed(0x4000_0000); // 0.25 s
        assert_eq!(q.to_millis(), 250);
        assert_eq!(q.to_nanos(), 250_000_000);
        assert_eq!(SignedFixed(-0x4000_0000).to_millis(), -250);
        assert_eq!(SignedFixed(-0x4000_0000).abs_millis(), 250);
        assert_eq!(SignedFixed::from_millis(1500), SignedFixed(0x1_8000_0000));
        assert_eq!(SignedFixed(i64::MIN).abs_millis(), 2_147_483_648_000);
        assert!(SignedFixed(-1).is_negative());
    }

    /// Hand derivation (all values 32.32):
    /// T1 = 0xE7B00000.00000000
    /// T2 = T1 + 1.0 s, T3 = T2 + 0.5 s, T4 = T1 + 2.0 s
    /// offset = ((T2-T1) + (T3-T4)) / 2 = (1.0 + (-0.5)) / 2 = 0.25 s = 0x40000000
    /// delay  = (T4-T1) - (T3-T2)       = 2.0 - 0.5         = 1.5 s  = 0x1_80000000
    #[test]
    fn offset_and_delay_known_answer() {
        let t1 = Timestamp(0xE7B0_0000_0000_0000);
        let t2 = Timestamp(0xE7B0_0001_0000_0000);
        let t3 = Timestamp(0xE7B0_0001_8000_0000);
        let t4 = Timestamp(0xE7B0_0002_0000_0000);
        let m = compute_measurement(t1, t2, t3, t4);
        assert_eq!(m.offset, SignedFixed(0x4000_0000));
        assert_eq!(m.delay, SignedFixed(0x1_8000_0000));
        assert!(!m.delay_saturated);
        assert_eq!(m.offset.to_millis(), 250);
        assert_eq!(m.delay.to_millis(), 1500);
    }

    /// Same exchange shifted so that T1 is 0.5 s before the era-0 → era-1
    /// rollover: T1 = 0xFFFFFFFF.80000000, T2 = 0x00000000.80000000 (wrapped),
    /// T3 = 0x00000001.00000000, T4 = 0x00000001.80000000. Wrapping
    /// differences give the same answers.
    #[test]
    fn offset_and_delay_across_era_rollover() {
        let m = compute_measurement(
            Timestamp(0xFFFF_FFFF_8000_0000),
            Timestamp(0x0000_0000_8000_0000),
            Timestamp(0x0000_0001_0000_0000),
            Timestamp(0x0000_0001_8000_0000),
        );
        assert_eq!(m.offset, SignedFixed(0x4000_0000));
        assert_eq!(m.delay, SignedFixed(0x1_8000_0000));
    }

    #[test]
    fn extreme_values_do_not_overflow() {
        // T4 - T1 = +2^63 - 1 units, T3 - T2 = -2^63 units: delay needs 65 bits.
        let m = compute_measurement(
            Timestamp(0),
            Timestamp(0x8000_0000_0000_0000),
            Timestamp(0),
            Timestamp(0x7FFF_FFFF_FFFF_FFFF),
        );
        assert!(m.delay_saturated);
        assert_eq!(m.delay, SignedFixed(i64::MAX));
        let _ = m.offset.to_nanos();
    }
}
