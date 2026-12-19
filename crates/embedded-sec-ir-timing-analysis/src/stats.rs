//! Pulse-train statistics.

use crate::pulse::{is_glitch, Level, Pulse};

/// Statistics for the pulses of one level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct LevelStats {
    /// Number of pulses (saturating).
    pub count: u32,
    /// Shortest duration, if any pulse was seen.
    pub min_us: Option<u32>,
    /// Longest duration, if any pulse was seen.
    pub max_us: Option<u32>,
    /// Sum of durations (saturating).
    pub total_us: u64,
}

impl LevelStats {
    fn add(&mut self, duration_us: u32) {
        self.count = self.count.saturating_add(1);
        self.min_us = Some(self.min_us.map_or(duration_us, |m| m.min(duration_us)));
        self.max_us = Some(self.max_us.map_or(duration_us, |m| m.max(duration_us)));
        self.total_us = self.total_us.saturating_add(u64::from(duration_us));
    }

    /// Mean duration (integer division), if any pulse was seen.
    #[must_use]
    pub fn mean_us(&self) -> Option<u32> {
        if self.count == 0 {
            return None;
        }
        u32::try_from(self.total_us / u64::from(self.count)).ok()
    }
}

/// Statistics over a raw pulse train (no merging or filtering applied).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct TrainStats {
    /// Total number of pulses (saturating).
    pub pulses: u32,
    /// Mark statistics.
    pub marks: LevelStats,
    /// Space statistics.
    pub spaces: LevelStats,
    /// Sum of all durations (saturating).
    pub total_duration_us: u64,
    /// Pulses that are glitches (zero-length or shorter than the threshold).
    pub glitches: u32,
    /// Zero-length pulses (also counted in `glitches`).
    pub zero_duration: u32,
    /// Pulses with the same level as the preceding pulse (malformed alternation).
    pub level_repeats: u32,
}

/// Computes [`TrainStats`] over `pulses`; pulses shorter than `glitch_threshold_us` (and
/// zero-length pulses) are counted as glitches. Work is linear in the input length.
pub fn statistics<I: IntoIterator<Item = Pulse>>(pulses: I, glitch_threshold_us: u32) -> TrainStats {
    let mut s = TrainStats::default();
    let mut previous: Option<Level> = None;
    for p in pulses {
        s.pulses = s.pulses.saturating_add(1);
        s.total_duration_us = s.total_duration_us.saturating_add(u64::from(p.duration_us));
        match p.level {
            Level::Mark => s.marks.add(p.duration_us),
            Level::Space => s.spaces.add(p.duration_us),
        }
        if is_glitch(p.duration_us, glitch_threshold_us) {
            s.glitches = s.glitches.saturating_add(1);
        }
        if p.duration_us == 0 {
            s.zero_duration = s.zero_duration.saturating_add(1);
        }
        if previous == Some(p.level) {
            s.level_repeats = s.level_repeats.saturating_add(1);
        }
        previous = Some(p.level);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pulse::PulseTrain;

    #[test]
    fn empty_train() {
        let s = statistics(PulseTrain::alternating(&[], Level::Mark), 100);
        assert_eq!(s, TrainStats::default());
        assert_eq!(s.marks.mean_us(), None);
    }

    #[test]
    fn counts_and_extremes() {
        let d = [9000, 4500, 560, 560, 560, 1690, 560, 0];
        let s = statistics(PulseTrain::alternating(&d, Level::Mark), 100);
        assert_eq!(s.pulses, 8);
        assert_eq!(s.marks.count, 4);
        assert_eq!(s.spaces.count, 4);
        assert_eq!(s.marks.min_us, Some(560));
        assert_eq!(s.marks.max_us, Some(9000));
        assert_eq!(s.spaces.min_us, Some(0));
        assert_eq!(s.spaces.max_us, Some(4500));
        // Marks (even indices): 9000, 560, 560, 560. Spaces: 4500, 560, 1690, 0.
        assert_eq!(s.total_duration_us, 9000 + 4500 + 560 + 560 + 560 + 1690 + 560);
        assert_eq!(s.glitches, 1);
        assert_eq!(s.zero_duration, 1);
        assert_eq!(s.level_repeats, 0);
        // Marks: 9000, 560, 560, 560 -> mean 10680 / 4 = 2670.
        assert_eq!(s.marks.mean_us(), Some(2670));
    }

    #[test]
    fn level_repeats_and_saturation() {
        let p = [
            Pulse::mark(u32::MAX),
            Pulse::mark(u32::MAX),
            Pulse::space(50),
        ];
        let s = statistics(PulseTrain::from_pulses(&p), 100);
        assert_eq!(s.level_repeats, 1);
        assert_eq!(s.glitches, 1);
        assert_eq!(s.total_duration_us, 2 * u64::from(u32::MAX) + 50);
        assert_eq!(s.marks.mean_us(), Some(u32::MAX));
    }
}
