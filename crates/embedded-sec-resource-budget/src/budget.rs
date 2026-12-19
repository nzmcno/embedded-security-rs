//! Checked budgets, nested sub-budgets and deadlines.

use crate::{Exhausted, Resource};

/// Something that can be charged: a [`Budget`] or a [`SubBudget`].
///
/// This is the seam that lets sub-budgets nest to any (static) depth.
pub trait Account {
    /// Charges `amount` if it is fully available; otherwise changes nothing.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] with the amount available along the whole chain.
    fn try_charge(&mut self, amount: u64) -> Result<(), Exhausted>;

    /// Amount that a `try_charge` could still consume right now.
    fn available(&self) -> u64;

    /// The resource being accounted.
    fn resource(&self) -> Resource;
}

/// A single-dimension budget with a hard limit.
///
/// ```rust
/// use embedded_sec_resource_budget::{Budget, Resource};
///
/// let mut probes = Budget::new(Resource::Operations, 10);
/// probes.try_consume(4)?;
/// {
///     let mut phase = probes.sub_budget(100); // limited by the parent's 6
///     assert!(phase.try_consume(7).is_err());
///     phase.try_consume(5)?;                  // charges the parent too
/// }
/// assert_eq!(probes.remaining(), 1);
/// # Ok::<(), embedded_sec_resource_budget::Exhausted>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Budget {
    resource: Resource,
    limit: u64,
    used: u64,
    peak_used: u64,
}

impl Budget {
    /// Creates a budget of `limit` units, nothing used.
    #[must_use]
    pub const fn new(resource: Resource, limit: u64) -> Self {
        Self {
            resource,
            limit,
            used: 0,
            peak_used: 0,
        }
    }

    /// Consumes `amount` if `amount <= remaining()`; otherwise changes nothing.
    ///
    /// Consuming 0 always succeeds.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] carrying the requested and remaining amounts.
    pub fn try_consume(&mut self, amount: u64) -> Result<(), Exhausted> {
        let remaining = self.remaining();
        if amount > remaining {
            return Err(Exhausted::new(self.resource, amount, remaining));
        }
        // amount <= limit - used, so this cannot overflow.
        self.used = self.used.saturating_add(amount);
        if self.used > self.peak_used {
            self.peak_used = self.used;
        }
        Ok(())
    }

    /// Returns `amount` units (saturating at zero used), e.g. to cancel a
    /// reservation. The peak is not lowered.
    pub fn release(&mut self, amount: u64) {
        self.used = self.used.saturating_sub(amount);
    }

    /// Clears `used` and `peak_used`; the limit is kept.
    pub fn reset(&mut self) {
        self.used = 0;
        self.peak_used = 0;
    }

    /// The configured limit.
    #[must_use]
    pub const fn limit(&self) -> u64 {
        self.limit
    }

    /// Units consumed and not released.
    #[must_use]
    pub const fn used(&self) -> u64 {
        self.used
    }

    /// Highest `used` value ever reached since creation or [`Budget::reset`].
    #[must_use]
    pub const fn peak_used(&self) -> u64 {
        self.peak_used
    }

    /// Units still available.
    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.used)
    }

    /// `true` when nothing remains.
    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        self.remaining() == 0
    }

    /// The resource label.
    #[must_use]
    pub const fn resource(&self) -> Resource {
        self.resource
    }

    /// Creates a child budget with its own `limit` that also charges `self`.
    ///
    /// The child can never consume more than `self` has left.
    pub fn sub_budget(&mut self, limit: u64) -> SubBudget<'_, Self> {
        SubBudget::new(self, limit)
    }
}

impl Account for Budget {
    fn try_charge(&mut self, amount: u64) -> Result<(), Exhausted> {
        self.try_consume(amount)
    }

    fn available(&self) -> u64 {
        self.remaining()
    }

    fn resource(&self) -> Resource {
        self.resource
    }
}

/// A child budget borrowing its parent: every successful consumption is
/// charged to the child **and** to every ancestor; a failed consumption
/// changes nothing anywhere.
///
/// Dropping a sub-budget does not refund the parent.
#[derive(Debug)]
pub struct SubBudget<'p, P: Account + ?Sized> {
    parent: &'p mut P,
    limit: u64,
    used: u64,
}

impl<'p, P: Account + ?Sized> SubBudget<'p, P> {
    /// Creates a child of `parent` with its own `limit`.
    pub fn new(parent: &'p mut P, limit: u64) -> Self {
        Self {
            parent,
            limit,
            used: 0,
        }
    }

    /// Consumes `amount` from this sub-budget and all ancestors, or nothing.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] with `available = min(own remaining, ancestors' available)`.
    pub fn try_consume(&mut self, amount: u64) -> Result<(), Exhausted> {
        let own = self.limit.saturating_sub(self.used);
        if amount > own {
            return Err(Exhausted::new(
                self.parent.resource(),
                amount,
                own.min(self.parent.available()),
            ));
        }
        // The parent either charges the whole amount or nothing.
        self.parent.try_charge(amount).map_err(|e| {
            Exhausted::new(e.resource, amount, own.min(e.available))
        })?;
        self.used = self.used.saturating_add(amount);
        Ok(())
    }

    /// Own limit (the effective limit may be lower, see [`SubBudget::remaining`]).
    #[must_use]
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Units consumed through this sub-budget.
    #[must_use]
    pub fn used(&self) -> u64 {
        self.used
    }

    /// Effective remaining amount: `min(own remaining, parent available)`.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        self.limit
            .saturating_sub(self.used)
            .min(self.parent.available())
    }

    /// `true` when nothing can be consumed.
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.remaining() == 0
    }

    /// Creates a grandchild budget charging this sub-budget and its ancestors.
    pub fn sub_budget(&mut self, limit: u64) -> SubBudget<'_, Self> {
        SubBudget::new(self, limit)
    }
}

impl<P: Account + ?Sized> Account for SubBudget<'_, P> {
    fn try_charge(&mut self, amount: u64) -> Result<(), Exhausted> {
        self.try_consume(amount)
    }

    fn available(&self) -> u64 {
        self.remaining()
    }

    fn resource(&self) -> Resource {
        self.parent.resource()
    }
}

/// A time allowance measured against a caller-supplied clock.
///
/// Elapsed time is `now_ms.saturating_sub(start_ms)`: a clock that goes
/// backwards counts as no elapsed time. The deadline is met while
/// `elapsed <= allowance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Deadline {
    start_ms: u64,
    allowance_ms: u64,
}

impl Deadline {
    /// Starts a deadline at `start_ms` lasting `allowance_ms`.
    #[must_use]
    pub const fn new(start_ms: u64, allowance_ms: u64) -> Self {
        Self {
            start_ms,
            allowance_ms,
        }
    }

    /// Milliseconds elapsed since the start (0 if the clock went backwards).
    #[must_use]
    pub const fn elapsed_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.start_ms)
    }

    /// Milliseconds left (0 once expired).
    #[must_use]
    pub const fn remaining_ms(&self, now_ms: u64) -> u64 {
        self.allowance_ms.saturating_sub(self.elapsed_ms(now_ms))
    }

    /// `true` once more than the allowance has elapsed.
    #[must_use]
    pub const fn is_expired(&self, now_ms: u64) -> bool {
        self.elapsed_ms(now_ms) > self.allowance_ms
    }

    /// Checks the deadline.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] (resource [`Resource::Milliseconds`], `requested` =
    /// elapsed, `available` = allowance) once expired.
    pub const fn check(&self, now_ms: u64) -> Result<(), Exhausted> {
        let elapsed = self.elapsed_ms(now_ms);
        if elapsed > self.allowance_ms {
            Err(Exhausted::new(
                Resource::Milliseconds,
                elapsed,
                self.allowance_ms,
            ))
        } else {
            Ok(())
        }
    }

    /// The configured allowance.
    #[must_use]
    pub const fn allowance_ms(&self) -> u64 {
        self.allowance_ms
    }

    /// The configured start time.
    #[must_use]
    pub const fn start_ms(&self) -> u64 {
        self.start_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_boundaries() {
        let mut b = Budget::new(Resource::Operations, 10);
        b.try_consume(0).unwrap();
        b.try_consume(4).unwrap();
        b.try_consume(6).unwrap();
        assert!(b.is_exhausted());
        assert_eq!(
            b.try_consume(1),
            Err(Exhausted::new(Resource::Operations, 1, 0))
        );
        b.try_consume(0).unwrap();
        assert_eq!(b.used(), 10);
        assert_eq!(b.peak_used(), 10);
    }

    #[test]
    fn failed_consume_changes_nothing() {
        let mut b = Budget::new(Resource::Bytes, 5);
        b.try_consume(3).unwrap();
        assert_eq!(b.try_consume(3), Err(Exhausted::new(Resource::Bytes, 3, 2)));
        assert_eq!(b.used(), 3);
    }

    #[test]
    fn release_and_peak() {
        let mut b = Budget::new(Resource::Bytes, 100);
        b.try_consume(60).unwrap();
        b.release(50);
        assert_eq!(b.used(), 10);
        assert_eq!(b.peak_used(), 60);
        b.release(u64::MAX);
        assert_eq!(b.used(), 0);
        b.reset();
        assert_eq!(b.peak_used(), 0);
        assert_eq!(b.limit(), 100);
    }

    #[test]
    fn extreme_values_do_not_overflow() {
        let mut b = Budget::new(Resource::Steps, u64::MAX);
        b.try_consume(u64::MAX).unwrap();
        assert_eq!(b.remaining(), 0);
        assert!(b.try_consume(u64::MAX).is_err());
        let mut z = Budget::new(Resource::Steps, 0);
        assert!(z.is_exhausted());
        z.try_consume(0).unwrap();
        assert!(z.try_consume(1).is_err());
    }

    #[test]
    fn sub_budget_limited_by_parent() {
        let mut parent = Budget::new(Resource::Operations, 10);
        parent.try_consume(5).unwrap();
        {
            let mut child = parent.sub_budget(100);
            assert_eq!(child.remaining(), 5);
            assert_eq!(
                child.try_consume(6),
                Err(Exhausted::new(Resource::Operations, 6, 5))
            );
            assert_eq!(child.used(), 0);
        }
        assert_eq!(parent.used(), 5);
    }

    #[test]
    fn sub_budget_limited_by_own_limit() {
        let mut parent = Budget::new(Resource::Operations, 10);
        let mut child = parent.sub_budget(3);
        child.try_consume(3).unwrap();
        assert_eq!(
            child.try_consume(1),
            Err(Exhausted::new(Resource::Operations, 1, 0))
        );
        assert!(child.is_exhausted());
        drop(child);
        assert_eq!(parent.used(), 3);
    }

    #[test]
    fn nested_sub_budgets_charge_every_ancestor() {
        let mut root = Budget::new(Resource::Bytes, 100);
        {
            let mut a = root.sub_budget(50);
            {
                let mut b = a.sub_budget(20);
                b.try_consume(15).unwrap();
                assert_eq!(b.remaining(), 5);
                // Grandchild failure leaves every level unchanged.
                assert!(b.try_consume(6).is_err());
                assert_eq!(b.used(), 15);
            }
            assert_eq!(a.used(), 15);
            assert_eq!(a.remaining(), 35);
        }
        assert_eq!(root.used(), 15);
    }

    #[test]
    fn ancestor_exhaustion_reported_through_chain() {
        let mut root = Budget::new(Resource::Bytes, 4);
        let mut a = root.sub_budget(100);
        let mut b = a.sub_budget(100);
        assert_eq!(b.try_consume(5), Err(Exhausted::new(Resource::Bytes, 5, 4)));
        b.try_consume(4).unwrap();
        assert_eq!(b.remaining(), 0);
    }

    #[test]
    fn deadline_boundaries() {
        let d = Deadline::new(1_000, 500);
        assert!(d.check(1_000).is_ok());
        assert!(d.check(1_500).is_ok());
        assert_eq!(
            d.check(1_501),
            Err(Exhausted::new(Resource::Milliseconds, 501, 500))
        );
        assert_eq!(d.remaining_ms(1_200), 300);
        assert_eq!(d.remaining_ms(9_999), 0);
        // Clock went backwards: treated as no time elapsed.
        assert!(d.check(0).is_ok());
        assert_eq!(d.elapsed_ms(0), 0);
        assert!(!d.is_expired(u64::MIN));
        assert!(d.is_expired(u64::MAX));
    }
}
