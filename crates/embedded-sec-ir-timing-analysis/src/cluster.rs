//! Bounded clustering of durations into timing classes, and base-unit estimation.

use crate::pulse::{Level, Pulse};
use crate::tolerance::Tolerance;

/// Clusters whose center is more than this many base units are excluded from the unit fit
/// (typically inter-frame gaps or long leaders of unrelated protocols).
pub const MAX_UNIT_MULTIPLE: u32 = 64;

/// One timing class: pulses of one level with similar durations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cluster {
    level: Level,
    count: u32,
    sum_us: u64,
    min_us: u32,
    max_us: u32,
}

impl Cluster {
    const EMPTY: Self = Self {
        level: Level::Mark,
        count: 0,
        sum_us: 0,
        min_us: 0,
        max_us: 0,
    };

    fn first(p: Pulse) -> Self {
        Self {
            level: p.level,
            count: 1,
            sum_us: u64::from(p.duration_us),
            min_us: p.duration_us,
            max_us: p.duration_us,
        }
    }

    fn absorb(&mut self, duration_us: u32) {
        self.count = self.count.saturating_add(1);
        self.sum_us = self.sum_us.saturating_add(u64::from(duration_us));
        self.min_us = self.min_us.min(duration_us);
        self.max_us = self.max_us.max(duration_us);
    }

    /// Level of the pulses in this class.
    #[must_use]
    pub const fn level(&self) -> Level {
        self.level
    }

    /// Number of member pulses (saturating).
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// Mean member duration (integer division); 0 for an empty class.
    #[must_use]
    pub fn center_us(&self) -> u32 {
        if self.count == 0 {
            return 0;
        }
        u32::try_from(self.sum_us / u64::from(self.count)).unwrap_or(u32::MAX)
    }

    /// Shortest member duration.
    #[must_use]
    pub const fn min_us(&self) -> u32 {
        self.min_us
    }

    /// Longest member duration.
    #[must_use]
    pub const fn max_us(&self) -> u32 {
        self.max_us
    }
}

/// Up to `N` timing classes.
///
/// Assignment is greedy and order dependent: each pulse joins the same-level class whose
/// current center is nearest and within tolerance; otherwise it opens a new class while
/// capacity remains, else it is counted in [`Clusters::unclustered`]. Because centers move as
/// members join, early members may end up slightly outside the final tolerance band. This is a
/// diagnostic summary, not an optimal clustering.
///
/// RAM: about `24 * N + 32` bytes (estimate: a `Cluster` is 24 bytes with padding).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clusters<const N: usize> {
    entries: [Cluster; N],
    len: usize,
    unclustered: u32,
    tolerance: Tolerance,
}

impl<const N: usize> Clusters<N> {
    /// Empty set using `tolerance` for membership.
    #[must_use]
    pub const fn new(tolerance: Tolerance) -> Self {
        Self {
            entries: [Cluster::EMPTY; N],
            len: 0,
            unclustered: 0,
            tolerance,
        }
    }

    /// Adds one pulse. Returns `false` if it could not be assigned (capacity exhausted).
    pub fn add(&mut self, pulse: Pulse) -> bool {
        let tolerance = self.tolerance;
        let mut best: Option<(usize, u32)> = None;
        for (i, c) in self.as_slice().iter().enumerate() {
            if c.level != pulse.level {
                continue;
            }
            let center = c.center_us();
            if !tolerance.matches(pulse.duration_us, center) {
                continue;
            }
            let diff = pulse.duration_us.abs_diff(center);
            match best {
                Some((_, d)) if d <= diff => {}
                _ => best = Some((i, diff)),
            }
        }
        if let Some((i, _)) = best {
            if let Some(c) = self.entries.get_mut(i) {
                c.absorb(pulse.duration_us);
                return true;
            }
        }
        if let Some(slot) = self.entries.get_mut(self.len) {
            *slot = Cluster::first(pulse);
            self.len += 1;
            true
        } else {
            self.unclustered = self.unclustered.saturating_add(1);
            false
        }
    }

    /// The classes found, in creation order.
    #[must_use]
    pub fn as_slice(&self) -> &[Cluster] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Number of classes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if no class exists.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Pulses that did not fit because all `N` classes were in use (saturating).
    #[must_use]
    pub const fn unclustered(&self) -> u32 {
        self.unclustered
    }

    /// Tolerance used for membership.
    #[must_use]
    pub const fn tolerance(&self) -> Tolerance {
        self.tolerance
    }

    /// Estimates a common base unit ("GCD-like") of the class centers.
    ///
    /// The shortest non-zero center is the provisional unit; each class is assigned the
    /// nearest integer multiple of it (classes above [`MAX_UNIT_MULTIPLE`] are excluded); the
    /// unit is then refined as `Σ member durations / Σ (members × multiple)`. The result is
    /// `consistent` if every fitted class center lies within the tolerance percent of its
    /// multiple of the refined unit. Returns `None` without non-empty classes.
    #[must_use]
    pub fn estimate_unit(&self) -> Option<UnitEstimate> {
        let classes = self.as_slice();
        let base = classes
            .iter()
            .map(Cluster::center_us)
            .filter(|&c| c > 0)
            .min()?;
        let mut numerator: u64 = 0;
        let mut denominator: u64 = 0;
        let mut fitted: u16 = 0;
        let mut excluded: u16 = 0;
        for c in classes {
            let center = c.center_us();
            if center == 0 {
                continue;
            }
            let multiple = nearest_multiple(center, base);
            if multiple > u64::from(MAX_UNIT_MULTIPLE) {
                excluded = excluded.saturating_add(1);
                continue;
            }
            numerator = numerator.saturating_add(c.sum_us);
            denominator = denominator.saturating_add(u64::from(c.count).saturating_mul(multiple));
            fitted = fitted.saturating_add(1);
        }
        if denominator == 0 {
            return None;
        }
        let unit_us = u32::try_from(numerator / denominator).unwrap_or(u32::MAX);
        if unit_us == 0 {
            return None;
        }
        let mut max_error_permille: u32 = 0;
        for c in classes {
            let center = c.center_us();
            if center == 0 {
                continue;
            }
            let multiple = nearest_multiple(center, base);
            if multiple > u64::from(MAX_UNIT_MULTIPLE) {
                continue;
            }
            let expected = multiple.saturating_mul(u64::from(unit_us));
            let error = u64::from(center).abs_diff(expected).saturating_mul(1000) / u64::from(unit_us);
            max_error_permille = max_error_permille.max(u32::try_from(error).unwrap_or(u32::MAX));
        }
        let consistent = max_error_permille <= u32::from(self.tolerance.percent()) * 10;
        Some(UnitEstimate {
            unit_us,
            fitted_classes: fitted,
            excluded_classes: excluded,
            max_error_permille,
            consistent,
        })
    }
}

/// `round(value / base)`, at least 1. `base` must be non-zero (callers guarantee it).
fn nearest_multiple(value: u32, base: u32) -> u64 {
    let base = u64::from(base.max(1));
    ((u64::from(value) + base / 2) / base).max(1)
}

/// Result of [`Clusters::estimate_unit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct UnitEstimate {
    /// Estimated base unit in microseconds (truncated).
    pub unit_us: u32,
    /// Classes used in the fit.
    pub fitted_classes: u16,
    /// Classes excluded because they exceed [`MAX_UNIT_MULTIPLE`] units.
    pub excluded_classes: u16,
    /// Largest deviation of a fitted class center from its multiple, in permille of the unit.
    pub max_error_permille: u32,
    /// `true` if `max_error_permille <= tolerance percent * 10`.
    pub consistent: bool,
}

/// Clusters all `pulses` into at most `N` classes.
pub fn cluster<I: IntoIterator<Item = Pulse>, const N: usize>(
    pulses: I,
    tolerance: Tolerance,
) -> Clusters<N> {
    let mut c = Clusters::new(tolerance);
    for p in pulses {
        c.add(p);
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pulse::PulseTrain;

    #[test]
    fn separates_levels_and_durations() {
        let d = [9000, 4500, 560, 560, 560, 1690, 560, 560];
        let c: Clusters<8> = cluster(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT);
        // Classes: Mark 9000, Space 4500, Mark ~560 (x3), Space ~560 (x2), Space 1690.
        assert_eq!(c.len(), 5);
        assert_eq!(c.unclustered(), 0);
        let marks560 = c.as_slice().get(2).unwrap();
        assert_eq!(marks560.level(), Level::Mark);
        assert_eq!(marks560.count(), 3);
        assert_eq!(marks560.center_us(), 560);
    }

    #[test]
    fn capacity_exhaustion_counts_unclustered() {
        let d = [100, 1000, 10_000, 100_000];
        let c: Clusters<2> = cluster(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT);
        assert_eq!(c.len(), 2);
        assert_eq!(c.unclustered(), 2);
    }

    #[test]
    fn zero_capacity_is_valid() {
        let d = [100, 200];
        let c: Clusters<0> = cluster(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT);
        assert!(c.is_empty());
        assert_eq!(c.unclustered(), 2);
        assert_eq!(c.estimate_unit(), None);
    }

    #[test]
    fn unit_estimate_for_sirc_like_classes() {
        // Marks 2400 (4 units), 1200 (2), 600 (1); spaces 600 (1). Unit 600 exactly.
        let d = [2400, 600, 1200, 600, 600, 600, 1200];
        let c: Clusters<8> = cluster(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT);
        let u = c.estimate_unit().unwrap();
        assert_eq!(u.unit_us, 600);
        assert_eq!(u.max_error_permille, 0);
        assert!(u.consistent);
        assert_eq!(u.excluded_classes, 0);
    }

    #[test]
    fn unit_estimate_excludes_long_gaps_and_flags_inconsistency() {
        // 1000 and 1500 are not integer multiples of a 1000 unit within 25 %:
        // multiple(1500, 1000) = round(1.5) = 2 -> unit = (1000 + 1500) / 3 = 833;
        // errors: |1000 - 833| = 167 -> 200 permille, |1500 - 1666| = 166 -> 199 permille.
        // A 100 ms class is excluded (> 64 units).
        let p = [Pulse::mark(1000), Pulse::space(1500), Pulse::mark(100_000)];
        let c: Clusters<4> = cluster(PulseTrain::from_pulses(&p), Tolerance::new(10, 0).unwrap());
        let u = c.estimate_unit().unwrap();
        assert_eq!(u.excluded_classes, 1);
        assert_eq!(u.fitted_classes, 2);
        assert_eq!(u.unit_us, 833);
        assert!(!u.consistent);
    }
}
