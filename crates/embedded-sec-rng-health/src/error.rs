use core::fmt;

/// A configuration was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The sample width is not in `1..=32` bits.
    InvalidSampleWidth,
    /// The min-entropy is zero or larger than a sample can hold.
    InvalidMinEntropy,
    /// The false alarm exponent is not in `20..=40`.
    InvalidFalseAlarmRate,
    /// The adaptive proportion test could never fail within its false alarm
    /// rate: even a window of identical samples is more likely than that.
    EntropyTooLow,
    /// The start-up phase is shorter than [`crate::MIN_STARTUP_SAMPLES`].
    StartupTooShort,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidSampleWidth => "sample width is not between 1 and 32 bits",
            Self::InvalidMinEntropy => "min-entropy is zero or exceeds the sample width",
            Self::InvalidFalseAlarmRate => "false alarm rate is not between 2^-20 and 2^-40",
            Self::EntropyTooLow => "min-entropy is too low for the adaptive proportion test",
            Self::StartupTooShort => "start-up phase is shorter than 1024 samples",
        })
    }
}

impl core::error::Error for Error {}

/// Why a noise source failed. Contains no sample value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Failure {
    /// The same value occurred too often in a row (SP 800-90B section 4.4.1).
    RepetitionCount,
    /// One value occurred too often in a window (SP 800-90B section 4.4.2).
    AdaptiveProportion,
    /// A sample did not fit the configured width. The configuration, the
    /// unpacking of samples or the driver is wrong.
    SampleOutOfRange,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RepetitionCount => "repetition count test failed",
            Self::AdaptiveProportion => "adaptive proportion test failed",
            Self::SampleOutOfRange => "sample exceeds the configured width",
        })
    }
}

impl core::error::Error for Failure {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn messages() {
        for (error, text) in [
            (Error::InvalidSampleWidth, "sample width is not between 1 and 32 bits"),
            (Error::InvalidMinEntropy, "min-entropy is zero or exceeds the sample width"),
            (Error::InvalidFalseAlarmRate, "false alarm rate is not between 2^-20 and 2^-40"),
            (Error::EntropyTooLow, "min-entropy is too low for the adaptive proportion test"),
            (Error::StartupTooShort, "start-up phase is shorter than 1024 samples"),
        ] {
            assert_eq!(error.to_string(), text);
        }
        for (failure, text) in [
            (Failure::RepetitionCount, "repetition count test failed"),
            (Failure::AdaptiveProportion, "adaptive proportion test failed"),
            (Failure::SampleOutOfRange, "sample exceeds the configured width"),
        ] {
            assert_eq!(failure.to_string(), text);
        }
    }
}
