//! Fuel-style step meter for bounding parser and analysis loops.

use crate::{Exhausted, Resource};

/// A fuel meter: each step burns one unit; when the fuel is gone every
/// further step fails. Cheap enough for inner parser loops (`u32` counters).
///
/// Invariant: `spent() + remaining() == initial fuel`.
///
/// ```rust
/// use embedded_sec_resource_budget::WorkMeter;
///
/// let mut meter = WorkMeter::new(3);
/// let mut processed = 0;
/// for _element in [1, 2, 3, 4, 5] {
///     if meter.step().is_err() {
///         break; // report "work budget exceeded" instead of looping on
///     }
///     processed += 1;
/// }
/// assert_eq!(processed, 3);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WorkMeter {
    remaining: u32,
    spent: u32,
}

impl WorkMeter {
    /// Creates a meter with `fuel` steps.
    #[must_use]
    pub const fn new(fuel: u32) -> Self {
        Self {
            remaining: fuel,
            spent: 0,
        }
    }

    /// Burns one step.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] (resource [`Resource::Steps`]) when no fuel is left.
    #[inline]
    pub fn step(&mut self) -> Result<(), Exhausted> {
        self.steps(1)
    }

    /// Burns `n` steps at once, or none if fewer than `n` remain.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when `n > remaining()`; the meter is unchanged.
    pub fn steps(&mut self, n: u32) -> Result<(), Exhausted> {
        if n > self.remaining {
            return Err(Exhausted::new(
                Resource::Steps,
                u64::from(n),
                u64::from(self.remaining),
            ));
        }
        self.remaining -= n;
        // spent + remaining == initial <= u32::MAX, so this cannot overflow.
        self.spent = self.spent.saturating_add(n);
        Ok(())
    }

    /// Steps left.
    #[must_use]
    pub const fn remaining(&self) -> u32 {
        self.remaining
    }

    /// Steps burnt so far.
    #[must_use]
    pub const fn spent(&self) -> u32 {
        self.spent
    }

    /// `true` when no fuel is left.
    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        self.remaining == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_fuel() {
        let mut m = WorkMeter::new(0);
        assert!(m.is_exhausted());
        assert_eq!(m.step(), Err(Exhausted::new(Resource::Steps, 1, 0)));
        m.steps(0).unwrap();
    }

    #[test]
    fn one_fuel() {
        let mut m = WorkMeter::new(1);
        m.step().unwrap();
        assert!(m.step().is_err());
        assert_eq!(m.spent(), 1);
        assert_eq!(m.remaining(), 0);
    }

    #[test]
    fn bulk_steps_are_all_or_nothing() {
        let mut m = WorkMeter::new(10);
        m.steps(7).unwrap();
        assert_eq!(m.steps(4), Err(Exhausted::new(Resource::Steps, 4, 3)));
        assert_eq!(m.remaining(), 3);
        m.steps(3).unwrap();
        assert_eq!(m.spent(), 10);
    }

    #[test]
    fn max_fuel() {
        let mut m = WorkMeter::new(u32::MAX);
        m.steps(u32::MAX).unwrap();
        assert_eq!(m.spent(), u32::MAX);
        assert!(m.step().is_err());
    }
}
