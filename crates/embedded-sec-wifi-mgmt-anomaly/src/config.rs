//! Detector tuning. Defaults are heuristics, not calibrated values.

use crate::error::ConfigError;

/// Which address a teardown flood is counted against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum FloodKey {
    /// Address 3 (BSSID). Catches floods in both directions of one BSS even
    /// when the attacker randomizes the transmitter address. Default.
    #[default]
    Bssid,
    /// Address 2 (transmitter).
    Transmitter,
}

/// Detector configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DetectorConfig {
    /// Sliding-window length for teardown floods (ms, > 0). Default 1 000.
    pub flood_window_ms: u64,
    /// Teardown frames per key within the window that raise
    /// `TeardownFlood` (1..=W). Default 10.
    pub flood_threshold: u16,
    /// Group-addressed teardown frames per key within the window that raise
    /// `GroupTeardownFlood` (1..=W). Default 3 (an AP shutting down normally
    /// sends one or two).
    pub group_flood_threshold: u16,
    /// Key for flood counting. Default [`FloodKey::Bssid`].
    pub flood_key: FloodKey,
    /// Allowed TSF regression before `TsfRegression` (µs). Default 0.
    pub tsf_tolerance_us: u64,
    /// Allowed |DS channel − reception channel| before `DsChannelMismatch`.
    /// Default 0. On 2.4 GHz, frames from overlapping adjacent channels can
    /// be received, so 1–4 may be appropriate; not calibrated.
    pub ds_channel_tolerance: u8,
    /// Minimum time between repeated findings of the same kind for the same
    /// key/BSS (ms). 0 reports every occurrence. Default 10 000.
    pub realert_interval_ms: u64,
    /// Entries not seen for this long are removed by `Detector::expire`
    /// (ms). Default 300 000.
    pub idle_timeout_ms: u64,
    /// Out-of-order input up to this many ms older than the newest timestamp
    /// is clamped to the newest; larger backward jumps are treated as a clock
    /// reset. Default 1 000.
    pub reorder_tolerance_ms: u64,
}

impl DetectorConfig {
    /// The documented defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            flood_window_ms: 1_000,
            flood_threshold: 10,
            group_flood_threshold: 3,
            flood_key: FloodKey::Bssid,
            tsf_tolerance_us: 0,
            ds_channel_tolerance: 0,
            realert_interval_ms: 10_000,
            idle_timeout_ms: 300_000,
            reorder_tolerance_ms: 1_000,
        }
    }

    /// Sets the flood window and both thresholds.
    #[must_use]
    pub const fn with_flood(mut self, window_ms: u64, threshold: u16, group_threshold: u16) -> Self {
        self.flood_window_ms = window_ms;
        self.flood_threshold = threshold;
        self.group_flood_threshold = group_threshold;
        self
    }

    /// Sets the flood key.
    #[must_use]
    pub const fn with_flood_key(mut self, key: FloodKey) -> Self {
        self.flood_key = key;
        self
    }

    /// Sets the TSF regression tolerance.
    #[must_use]
    pub const fn with_tsf_tolerance_us(mut self, tolerance_us: u64) -> Self {
        self.tsf_tolerance_us = tolerance_us;
        self
    }

    /// Sets the DS channel tolerance.
    #[must_use]
    pub const fn with_ds_channel_tolerance(mut self, tolerance: u8) -> Self {
        self.ds_channel_tolerance = tolerance;
        self
    }

    /// Sets the re-alert interval.
    #[must_use]
    pub const fn with_realert_interval_ms(mut self, interval_ms: u64) -> Self {
        self.realert_interval_ms = interval_ms;
        self
    }

    /// Sets the idle timeout used by `Detector::expire`.
    #[must_use]
    pub const fn with_idle_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.idle_timeout_ms = timeout_ms;
        self
    }

    /// Sets the reorder tolerance.
    #[must_use]
    pub const fn with_reorder_tolerance_ms(mut self, tolerance_ms: u64) -> Self {
        self.reorder_tolerance_ms = tolerance_ms;
        self
    }

    /// Checks the configuration against a per-key history capacity `capacity`.
    ///
    /// # Errors
    ///
    /// [`ConfigError::ZeroWindow`], [`ConfigError::ZeroThreshold`] or
    /// [`ConfigError::ThresholdExceedsCapacity`].
    pub fn validate(&self, capacity: usize) -> Result<(), ConfigError> {
        if self.flood_window_ms == 0 {
            return Err(ConfigError::ZeroWindow);
        }
        for threshold in [self.flood_threshold, self.group_flood_threshold] {
            if threshold == 0 {
                return Err(ConfigError::ZeroThreshold);
            }
            if usize::from(threshold) > capacity {
                return Err(ConfigError::ThresholdExceedsCapacity {
                    threshold,
                    capacity,
                });
            }
        }
        Ok(())
    }
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate_for_16() {
        let c = DetectorConfig::default();
        assert_eq!(c, DetectorConfig::new());
        assert_eq!(c.validate(16), Ok(()));
        assert_eq!(c.validate(10), Ok(()));
        assert_eq!(
            c.validate(9),
            Err(ConfigError::ThresholdExceedsCapacity {
                threshold: 10,
                capacity: 9
            })
        );
        assert_eq!(
            c.validate(0),
            Err(ConfigError::ThresholdExceedsCapacity {
                threshold: 10,
                capacity: 0
            })
        );
    }

    #[test]
    fn rejects_zero_values() {
        let c = DetectorConfig::new().with_flood(0, 5, 2);
        assert_eq!(c.validate(16), Err(ConfigError::ZeroWindow));
        let c = DetectorConfig::new().with_flood(1_000, 0, 2);
        assert_eq!(c.validate(16), Err(ConfigError::ZeroThreshold));
        let c = DetectorConfig::new().with_flood(1_000, 5, 0);
        assert_eq!(c.validate(16), Err(ConfigError::ZeroThreshold));
        let c = DetectorConfig::new().with_flood(1_000, 5, 17);
        assert_eq!(
            c.validate(16),
            Err(ConfigError::ThresholdExceedsCapacity {
                threshold: 17,
                capacity: 16
            })
        );
        let c = DetectorConfig::new().with_flood(1, 1, 1);
        assert_eq!(c.validate(1), Ok(()));
    }

    #[test]
    fn builders_set_fields() {
        let c = DetectorConfig::new()
            .with_flood_key(FloodKey::Transmitter)
            .with_tsf_tolerance_us(5)
            .with_ds_channel_tolerance(2)
            .with_realert_interval_ms(7)
            .with_idle_timeout_ms(8)
            .with_reorder_tolerance_ms(9);
        assert_eq!(c.flood_key, FloodKey::Transmitter);
        assert_eq!(c.tsf_tolerance_us, 5);
        assert_eq!(c.ds_channel_tolerance, 2);
        assert_eq!(c.realert_interval_ms, 7);
        assert_eq!(c.idle_timeout_ms, 8);
        assert_eq!(c.reorder_tolerance_ms, 9);
    }
}
