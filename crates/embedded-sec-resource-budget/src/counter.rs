//! Saturating diagnostic counters and gauges with high-water marks.

/// A monotonically increasing `u64` counter that saturates at `u64::MAX`
/// instead of wrapping (a wrapped counter could hide a flood).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Counter(u64);

impl Counter {
    /// A counter at zero.
    #[must_use]
    pub const fn new() -> Self {
        Self(0)
    }

    /// Adds one.
    pub fn increment(&mut self) {
        self.add(1);
    }

    /// Adds `n`, saturating.
    pub fn add(&mut self, n: u64) {
        self.0 = self.0.saturating_add(n);
    }

    /// Current value.
    #[must_use]
    pub const fn get(&self) -> u64 {
        self.0
    }

    /// `true` once the counter reached `u64::MAX` (further additions are lost).
    #[must_use]
    pub const fn is_saturated(&self) -> bool {
        self.0 == u64::MAX
    }

    /// Back to zero.
    pub fn reset(&mut self) {
        self.0 = 0;
    }
}

/// A `u64` level (queue depth, bytes buffered, open flows) that tracks its
/// high-water mark. Increase saturates at `u64::MAX`, decrease at 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Gauge {
    value: u64,
    peak: u64,
}

impl Gauge {
    /// A gauge at zero with peak zero.
    #[must_use]
    pub const fn new() -> Self {
        Self { value: 0, peak: 0 }
    }

    /// Sets the level.
    pub fn set(&mut self, value: u64) {
        self.value = value;
        self.update_peak();
    }

    /// Raises the level by `n` (saturating).
    pub fn increase(&mut self, n: u64) {
        self.value = self.value.saturating_add(n);
        self.update_peak();
    }

    /// Lowers the level by `n` (saturating at 0).
    pub fn decrease(&mut self, n: u64) {
        self.value = self.value.saturating_sub(n);
    }

    /// Current level.
    #[must_use]
    pub const fn get(&self) -> u64 {
        self.value
    }

    /// Highest level since creation or the last [`Gauge::reset_peak`].
    #[must_use]
    pub const fn peak(&self) -> u64 {
        self.peak
    }

    /// Sets the peak to the current level.
    pub fn reset_peak(&mut self) {
        self.peak = self.value;
    }

    fn update_peak(&mut self) {
        if self.value > self.peak {
            self.peak = self.value;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_saturates() {
        let mut c = Counter::new();
        c.increment();
        assert_eq!(c.get(), 1);
        c.add(u64::MAX);
        assert!(c.is_saturated());
        c.increment();
        assert_eq!(c.get(), u64::MAX);
        c.reset();
        assert_eq!(c, Counter::default());
    }

    #[test]
    fn gauge_tracks_peak() {
        let mut g = Gauge::new();
        g.increase(5);
        g.increase(3);
        g.decrease(6);
        assert_eq!(g.get(), 2);
        assert_eq!(g.peak(), 8);
        g.decrease(100);
        assert_eq!(g.get(), 0);
        g.set(4);
        assert_eq!(g.peak(), 8);
        g.reset_peak();
        assert_eq!(g.peak(), 4);
        g.increase(u64::MAX);
        assert_eq!(g.get(), u64::MAX);
        assert_eq!(g.peak(), u64::MAX);
    }
}
