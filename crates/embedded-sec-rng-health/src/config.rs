use crate::cutoff;
use crate::error::Error;

/// Shortest start-up phase that SP 800-90B section 4.3, requirement 4 allows.
pub const MIN_STARTUP_SAMPLES: u32 = 1024;

/// Adaptive proportion window for binary sources (SP 800-90B section 4.4.2).
const BINARY_WINDOW: u32 = 1024;
/// Adaptive proportion window for all other sources (SP 800-90B section 4.4.2).
const NON_BINARY_WINDOW: u32 = 512;

/// Assessed min-entropy of the noise source, per sample, in thousandths of a bit.
///
/// This is the `H` of SP 800-90B: the result of an assessment of the raw noise
/// source, which this crate cannot do. When converting an assessment result,
/// round **down**. A value that is too low makes the tests less sensitive; a value
/// that is too high causes false alarms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MinEntropy(u32);

impl MinEntropy {
    /// `millibits / 1000` bits per sample.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidMinEntropy`] unless `millibits` is in `1..=32_000`.
    pub const fn from_millibits(millibits: u32) -> Result<Self, Error> {
        if millibits == 0 || millibits > 32_000 {
            return Err(Error::InvalidMinEntropy);
        }
        Ok(Self(millibits))
    }

    /// The value in thousandths of a bit.
    #[must_use]
    pub const fn millibits(self) -> u32 {
        self.0
    }
}

/// Accepted false alarm probability, `alpha = 2^-exponent`.
///
/// It applies per tested sample for the repetition count test and per window for
/// the adaptive proportion test, so a fast source needs a larger exponent. The
/// second one is not a strict bound by default: for sources with much entropy per
/// sample the actual rate is many times higher, see [`Config::proportion_cutoff`]
/// and [`Config::with_strict_proportion_cutoff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FalseAlarmRate(u32);

impl FalseAlarmRate {
    /// `2^-exponent`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidFalseAlarmRate`] unless `exponent` is in `20..=40`, the
    /// range recommended by SP 800-90B section 4.3, requirement 3.
    pub const fn from_exponent(exponent: u32) -> Result<Self, Error> {
        if exponent < 20 || exponent > 40 {
            return Err(Error::InvalidFalseAlarmRate);
        }
        Ok(Self(exponent))
    }

    /// The `a` in `alpha = 2^-a`.
    #[must_use]
    pub const fn exponent(self) -> u32 {
        self.0
    }
}

/// Checked test parameters with their cutoffs.
///
/// Building one takes thousands of wide multiplications and divisions. All
/// functions are `const`, so firmware can do it at compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Config {
    sample_bits: u32,
    min_entropy: MinEntropy,
    false_alarm_rate: FalseAlarmRate,
    window: u32,
    repetition_cutoff: u32,
    proportion_cutoff: u32,
    startup_samples: u32,
}

impl Config {
    /// Computes the cutoffs for samples of `sample_bits` bits.
    ///
    /// `sample_bits == 1` selects the window for binary sources. A source with
    /// only two distinct outputs is binary even if it encodes them in more bits:
    /// map them to 0 and 1 and pass 1 here.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidSampleWidth`] unless `sample_bits` is in `1..=32`.
    /// - [`Error::InvalidMinEntropy`] if `min_entropy` exceeds `sample_bits` bits.
    /// - [`Error::EntropyTooLow`] if `min_entropy` times the window length is
    ///   smaller than the false alarm exponent.
    pub const fn new(
        sample_bits: u32,
        min_entropy: MinEntropy,
        false_alarm_rate: FalseAlarmRate,
    ) -> Result<Self, Error> {
        if sample_bits == 0 || sample_bits > 32 {
            return Err(Error::InvalidSampleWidth);
        }
        let millibits = min_entropy.millibits();
        if millibits > sample_bits * 1000 {
            return Err(Error::InvalidMinEntropy);
        }
        let window = if sample_bits == 1 {
            BINARY_WINDOW
        } else {
            NON_BINARY_WINDOW
        };
        let exponent = false_alarm_rate.exponent();
        let Some(proportion_cutoff) = cutoff::proportion(window, millibits, exponent) else {
            return Err(Error::EntropyTooLow);
        };
        Ok(Self {
            sample_bits,
            min_entropy,
            false_alarm_rate,
            window,
            repetition_cutoff: cutoff::repetition(millibits, exponent),
            proportion_cutoff,
            startup_samples: MIN_STARTUP_SAMPLES,
        })
    }

    /// The same configuration with a longer start-up phase.
    ///
    /// # Errors
    ///
    /// [`Error::StartupTooShort`] if `samples` is below [`MIN_STARTUP_SAMPLES`].
    pub const fn with_startup_samples(mut self, samples: u32) -> Result<Self, Error> {
        if samples < MIN_STARTUP_SAMPLES {
            return Err(Error::StartupTooShort);
        }
        self.startup_samples = samples;
        Ok(self)
    }

    /// The same configuration with a proportion cutoff that keeps the false alarm
    /// rate per window at or below `alpha`.
    ///
    /// The published formula, which [`Config::new`] uses, ignores that the first
    /// sample of a window always matches itself; see
    /// [`proportion_cutoff`](Self::proportion_cutoff) for the consequences. This
    /// cutoff takes it into account and is equal or one higher, so the test needs at
    /// most one more occurrence to fail. It fits the text of SP 800-90B section 4.4.2
    /// but does not reproduce Table 2 there.
    ///
    /// Use it for samples with much entropy, about 12 bits and more, where the
    /// published formula gives many times more false alarms than `alpha`.
    ///
    /// # Errors
    ///
    /// [`Error::EntropyTooLow`] if `min_entropy` times one less than the window
    /// length is smaller than the false alarm exponent.
    pub const fn with_strict_proportion_cutoff(mut self) -> Result<Self, Error> {
        let Some(cutoff) = cutoff::strict_proportion(
            self.window,
            self.min_entropy.millibits(),
            self.false_alarm_rate.exponent(),
        ) else {
            return Err(Error::EntropyTooLow);
        };
        self.proportion_cutoff = cutoff;
        Ok(self)
    }

    /// Sample width in bits.
    #[must_use]
    pub const fn sample_bits(&self) -> u32 {
        self.sample_bits
    }

    /// Assessed min-entropy per sample.
    #[must_use]
    pub const fn min_entropy(&self) -> MinEntropy {
        self.min_entropy
    }

    /// Accepted false alarm probability.
    #[must_use]
    pub const fn false_alarm_rate(&self) -> FalseAlarmRate {
        self.false_alarm_rate
    }

    /// Window length of the adaptive proportion test: 1024 for binary sources,
    /// 512 for all others.
    #[must_use]
    pub const fn window(&self) -> u32 {
        self.window
    }

    /// The repetition count test fails when a value occurs this many times in a
    /// row: `1 + ceil(-log2(alpha) / H)`, exact.
    #[must_use]
    pub const fn repetition_cutoff(&self) -> u32 {
        self.repetition_cutoff
    }

    /// The adaptive proportion test fails when the first value of a window occurs
    /// this many times in it, itself included.
    ///
    /// Unless [`with_strict_proportion_cutoff`](Self::with_strict_proportion_cutoff)
    /// was used, this is the formula of SP 800-90B section 4.4.2, footnote 10, which
    /// reproduces Table 2 there, with a minimum of 2. Rounding in the computation
    /// can only raise it, which favours a missed failure over a false alarm; it
    /// matters only if the exact probability is within a factor of `1 + 2^-37` of
    /// `alpha`.
    ///
    /// That formula ignores that the first sample always matches itself, although the
    /// text of section 4.4.2 asks for a bound on the count that includes it. The
    /// false alarm rate per window can therefore exceed `alpha`, and by far for
    /// large `H`:
    ///
    /// | `H` | `alpha` | cutoff | false alarms per window |
    /// |---|---|---|---|
    /// | 8 | 2^-20 = 9.5e-7 | 13 | 1.2e-6 |
    /// | 16 | 2^-20 = 9.5e-7 | 3 | 3.0e-5 |
    /// | 32 | 2^-40 = 9.1e-13 | 2 | 1.2e-7 |
    ///
    /// A larger exponent helps only if it raises the cutoff. From about `H = 28.5`
    /// the cutoff is 2 for every accepted exponent, and the rate is `511 * 2^-H`.
    #[must_use]
    pub const fn proportion_cutoff(&self) -> u32 {
        self.proportion_cutoff
    }

    /// Number of consecutive samples that must pass before the source counts as
    /// operational.
    #[must_use]
    pub const fn startup_samples(&self) -> u32 {
        self.startup_samples
    }

    /// Largest value that fits the sample width.
    pub(crate) const fn max_sample(&self) -> u32 {
        // `sample_bits` is in 1..=32.
        u32::MAX >> (32 - self.sample_bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(bits: u32, millibits: u32, exponent: u32) -> Result<Config, Error> {
        Config::new(
            bits,
            MinEntropy::from_millibits(millibits)?,
            FalseAlarmRate::from_exponent(exponent)?,
        )
    }

    #[test]
    fn parameter_ranges() {
        assert_eq!(config(8, 0, 20), Err(Error::InvalidMinEntropy));
        assert_eq!(config(32, 32_001, 20), Err(Error::InvalidMinEntropy));
        assert_eq!(config(8, 8000, 19), Err(Error::InvalidFalseAlarmRate));
        assert_eq!(config(8, 8000, 41), Err(Error::InvalidFalseAlarmRate));
        assert_eq!(config(0, 1000, 20), Err(Error::InvalidSampleWidth));
        assert_eq!(config(33, 1000, 20), Err(Error::InvalidSampleWidth));
        for bits in [1, 2, 31, 32] {
            assert!(config(bits, bits * 1000, 20).is_ok(), "{bits}");
            assert!(config(bits, bits * 1000, 40).is_ok(), "{bits}");
        }
    }

    #[test]
    fn entropy_must_fit_the_sample() {
        assert!(config(1, 1000, 20).is_ok());
        assert_eq!(config(1, 1001, 20), Err(Error::InvalidMinEntropy));
        assert_eq!(config(8, 8001, 20), Err(Error::InvalidMinEntropy));
    }

    #[test]
    fn window_depends_on_the_alphabet() {
        assert_eq!(config(1, 500, 20).map(|c| c.window()), Ok(1024));
        assert_eq!(config(2, 500, 20).map(|c| c.window()), Ok(512));
        assert_eq!(config(32, 500, 20).map(|c| c.window()), Ok(512));
    }

    #[test]
    fn too_little_entropy_is_refused() {
        // 0.039 * 512 < 20 <= 0.040 * 512
        assert_eq!(config(8, 39, 20), Err(Error::EntropyTooLow));
        assert!(config(8, 40, 20).is_ok());
    }

    #[test]
    fn startup_length() {
        let config = config(8, 8000, 20).unwrap();
        assert_eq!(config.startup_samples(), 1024);
        assert_eq!(config.with_startup_samples(0), Err(Error::StartupTooShort));
        assert_eq!(config.with_startup_samples(1023), Err(Error::StartupTooShort));
        assert_eq!(config.with_startup_samples(1024), Ok(config));
        let longer = config.with_startup_samples(u32::MAX).unwrap();
        assert_eq!(longer.startup_samples(), u32::MAX);
    }

    #[test]
    fn getters_return_the_inputs() {
        let config = config(12, 3500, 30).unwrap();
        assert_eq!(config.sample_bits(), 12);
        assert_eq!(config.min_entropy().millibits(), 3500);
        assert_eq!(config.false_alarm_rate().exponent(), 30);
        // 1 + ceil(30 / 3.5) = 1 + 9
        assert_eq!(config.repetition_cutoff(), 10);
    }

    #[test]
    fn sample_limits() {
        for (bits, max) in [(1, 1), (2, 3), (8, 255), (31, u32::MAX / 2), (32, u32::MAX)] {
            let config = config(bits, 500, 20).unwrap();
            assert_eq!(config.max_sample(), max, "{bits}");
        }
    }
}
