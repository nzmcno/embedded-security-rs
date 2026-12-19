//! Timing tolerance.

use crate::error::Error;

/// Allowed deviation of a measured duration from a nominal one.
///
/// A duration `d` matches nominal `n` if `|d - n| <= max(n * percent / 100, min_abs_us)`.
/// The absolute floor keeps very short nominal durations from becoming unmatchable through
/// receiver latency. `percent` is limited to [`Tolerance::MAX_PERCENT`] so that the 1×/2×
/// duration classes of the supported protocols stay distinguishable; decoders additionally
/// pick the nearest nominal value when several match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tolerance {
    percent: u8,
    min_abs_us: u32,
}

impl Tolerance {
    /// Largest accepted `percent`.
    pub const MAX_PERCENT: u8 = 50;

    /// ±25 % with a 60 µs floor. Demodulating receivers commonly stretch or shorten marks by
    /// up to ~100 µs; 25 % of the 562.5 µs NEC unit is ~140 µs. This is a starting point, not
    /// a measured optimum.
    pub const DEFAULT: Self = Self {
        percent: 25,
        min_abs_us: 60,
    };

    /// Creates a tolerance.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidTolerance`] if `percent > MAX_PERCENT`.
    pub const fn new(percent: u8, min_abs_us: u32) -> Result<Self, Error> {
        if percent > Self::MAX_PERCENT {
            Err(Error::InvalidTolerance)
        } else {
            Ok(Self {
                percent,
                min_abs_us,
            })
        }
    }

    /// Relative part in percent.
    #[must_use]
    pub const fn percent(self) -> u8 {
        self.percent
    }

    /// Absolute floor in microseconds.
    #[must_use]
    pub const fn min_abs_us(self) -> u32 {
        self.min_abs_us
    }

    /// Largest allowed deviation from `nominal_us`, in microseconds.
    #[must_use]
    pub fn allowed_deviation_us(self, nominal_us: u32) -> u64 {
        let relative = u64::from(nominal_us) * u64::from(self.percent) / 100;
        relative.max(u64::from(self.min_abs_us))
    }

    /// `true` if `duration_us` is within tolerance of `nominal_us`.
    #[must_use]
    pub fn matches(self, duration_us: u32, nominal_us: u32) -> bool {
        u64::from(duration_us.abs_diff(nominal_us)) <= self.allowed_deviation_us(nominal_us)
    }
}

impl Default for Tolerance {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Relative deviation of `duration_us` from `nominal_us` in permille (saturating).
/// A zero nominal is treated as 1 µs.
pub(crate) fn deviation_permille(duration_us: u32, nominal_us: u32) -> u32 {
    let diff = u64::from(duration_us.abs_diff(nominal_us));
    let dev = diff * 1000 / u64::from(nominal_us.max(1));
    u32::try_from(dev).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_large_percent() {
        assert_eq!(Tolerance::new(51, 0), Err(Error::InvalidTolerance));
        assert!(Tolerance::new(50, 0).is_ok());
        assert!(Tolerance::new(0, 0).is_ok());
    }

    #[test]
    fn matching_boundaries() {
        let t = Tolerance::new(25, 0).unwrap();
        // 25 % of 1000 = 250.
        assert!(t.matches(750, 1000));
        assert!(t.matches(1250, 1000));
        assert!(!t.matches(749, 1000));
        assert!(!t.matches(1251, 1000));
    }

    #[test]
    fn absolute_floor_applies() {
        let t = Tolerance::new(10, 60).unwrap();
        // 10 % of 100 = 10 < 60 floor.
        assert!(t.matches(160, 100));
        assert!(!t.matches(161, 100));
    }

    #[test]
    fn extremes_do_not_overflow() {
        let t = Tolerance::new(50, u32::MAX).unwrap();
        assert!(t.matches(u32::MAX, 0));
        assert!(t.matches(0, u32::MAX));
        assert_eq!(deviation_permille(u32::MAX, 1), u32::MAX);
        assert_eq!(deviation_permille(5, 0), 5000);
        assert_eq!(deviation_permille(1100, 1000), 100);
    }
}
