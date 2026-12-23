//! The state machine.

use core::marker::PhantomData;

use crate::record::StoredBucket;
use crate::{Limits, LockReason, Now, Record, Refusal, Scope, StalePermit, StoredState};

/// How to start when there is no usable stored state. There is no default: the
/// caller has to decide what the missing state means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Recovery {
    /// Start without failures.
    ///
    /// Only for a device that is *known* to start for the first time, for
    /// example from a provisioning step. Erased flash alone does not prove it: a
    /// power cut between erase and write looks the same.
    FirstBoot,
    /// Assume the worst without locking: every attempt in a bucket waits the
    /// longest delay, also the first one, until an attempt in that bucket
    /// succeeds. Until every bucket has had a success, the global policy uses its
    /// longest delay as well.
    ///
    /// Failures are counted from zero, so a lockout starts anew. An attacker who
    /// can make the state unreadable again and again, for example by power cuts
    /// with a single storage slot, never reaches it and keeps one guess per
    /// longest delay and bucket.
    LongestDelay,
    /// Refuse every attempt until an administrative reset.
    Locked,
}

/// Permission to check one credential.
///
/// The attempt is already counted as a failure. After a success, hand the permit
/// to [`Throttle::record_success`]. In every other case do nothing: a permit
/// that is dropped, leaked or lost in a crash leaves the failure counted.
///
/// A permit can be neither copied nor cloned:
///
/// ```compile_fail,E0277
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<embedded_sec_auth_throttle::Permit>();
/// ```
///
/// Use it only with the throttle that issued it. Another instance cannot detect
/// the mix-up in general.
#[derive(Debug)]
#[must_use = "the attempt stays counted as failed unless the permit is passed to `record_success`"]
pub struct Permit {
    bucket: usize,
    /// Value of [`Timing::begun`] after this attempt was counted.
    begun: u32,
    generation: u32,
}

impl Permit {
    /// Ends the attempt as failed. Same as dropping the permit; it only makes
    /// the intention visible.
    pub fn fail(self) {}
}

/// A state change that must reach the storage before its result may be used.
///
/// After [`Throttle::begin`] the result is the [`Permit`]. If the change is
/// dropped or cannot be written, there is no permit and the attempt stays
/// counted in memory. Without a permit, do not check the credential.
///
/// It borrows the throttle, so that no newer record can be written in between.
#[derive(Debug)]
#[must_use = "the change must be written to storage before its result may be used"]
pub struct PendingWrite<'t, T> {
    record: Record,
    outcome: T,
    _throttle: PhantomData<&'t mut ()>,
}

impl<T> PendingWrite<'_, T> {
    /// The record to write.
    pub const fn record(&self) -> &Record {
        &self.record
    }

    /// Writes the record with `write` and returns the result only if `write`
    /// succeeded.
    ///
    /// `write` must return `Ok` only when the record would survive a power cut.
    /// Read it back if the storage does not verify writes.
    ///
    /// # Errors
    ///
    /// The error of `write`. The credential must not be checked then.
    pub fn persist_with<E>(
        self,
        write: impl FnOnce(&Record) -> Result<(), E>,
    ) -> Result<T, E> {
        write(&self.record)?;
        Ok(self.outcome)
    }

    /// For storage that does not fit [`persist_with`](Self::persist_with), such
    /// as asynchronous drivers: write [`record`](Self::record) first, then call
    /// this.
    ///
    /// Calling it without a completed write brings back the flaw that this crate
    /// is meant to prevent: cutting the power then hides the attempt.
    pub fn confirm_persisted(self) -> T {
        self.outcome
    }
}

/// What a bucket needs to know within one boot.
#[derive(Debug, Clone, Copy)]
struct Timing {
    /// Uptime at which the current wait started.
    origin_ms: u64,
    /// The wait started before the last boot. Only then may the wall clock
    /// shorten it.
    carried_over: bool,
    /// Attempts begun in this boot, wrapping.
    begun: u32,
}

/// Limits failed authentication attempts over `B` independent buckets (1 to 8).
///
/// A bucket is a small index chosen by the caller: one per interface if there is
/// one credential, one per account if there are several. A success clears the
/// whole bucket, so accounts must not share one. If the bucket is derived from
/// something an attacker can choose, the global policy in [`Limits`] still bounds
/// the total.
///
/// ```
/// use embedded_sec_auth_throttle::{Limits, Now, Recovery, Refusal, Throttle};
///
/// # fn write_to_flash(_: &[u8]) -> Result<(), ()> { Ok(()) }
/// # fn credential_is_correct() -> bool { true }
/// const WEB: usize = 0;
/// let mut throttle: Throttle<2> =
///     Throttle::recover(Limits::default(), Recovery::FirstBoot, Now::uptime(0));
///
/// match throttle.begin(WEB, Now::uptime(1_500)) {
///     Err(Refusal::Wait { remaining_ms, .. }) => println!("wait {remaining_ms} ms"),
///     Err(refusal) => println!("{refusal}"),
///     Ok(pending) => {
///         // Counted as failed and stored before the credential is looked at.
///         let permit = pending.persist_with(|record| write_to_flash(record.as_bytes()))?;
///         if credential_is_correct() {
///             throttle
///                 .record_success(permit)
///                 .map_err(|_| ())?
///                 .persist_with(|record| write_to_flash(record.as_bytes()))?;
///         } else {
///             permit.fail();
///         }
///     }
/// }
/// assert_eq!(throttle.failures(WEB), Some(0));
/// # Ok::<(), ()>(())
/// ```
#[derive(Debug)]
pub struct Throttle<const B: usize> {
    limits: Limits,
    state: StoredState<B>,
    timing: [Timing; B],
    /// Distinguishes permits from before an administrative reset.
    generation: u32,
}

impl<const B: usize> Throttle<B> {
    /// Continues from a stored state, normally once after boot.
    ///
    /// Every bucket with failures waits its full delay again from `now` on, so
    /// that a reboot never shortens a wait.
    #[must_use]
    pub fn restore(limits: Limits, state: StoredState<B>, now: Now) -> Self {
        let timing = Timing { origin_ms: now.uptime_ms, carried_over: true, begun: 0 };
        Self { limits, state, timing: [timing; B], generation: 0 }
    }

    /// Starts without a stored state, see [`Recovery`].
    ///
    /// Write [`record`](Self::record) after a recovery, to both slots if two are
    /// used, in the order given at [`StoredState::decode_newest`]. The sequence
    /// starts at zero; if a monotonic counter is used, add
    /// [`with_sequence_floor`](Self::with_sequence_floor) before that.
    #[must_use]
    pub fn recover(limits: Limits, recovery: Recovery, now: Now) -> Self {
        let mut state = StoredState::<B>::empty();
        match recovery {
            Recovery::FirstBoot => {}
            Recovery::LongestDelay => {
                for bucket in &mut state.buckets {
                    bucket.history_unknown = true;
                }
            }
            Recovery::Locked => state.locked = true,
        }
        Self::restore(limits, state, now)
    }

    /// Raises the sequence number to at least `sequence`, the value of the
    /// caller's monotonic counter.
    #[must_use]
    pub fn with_sequence_floor(mut self, sequence: u64) -> Self {
        self.state.sequence = self.state.sequence.max(sequence);
        self
    }

    /// Whether an attempt would be allowed now. Counts nothing.
    ///
    /// Needs `&mut self` only to follow a clock that went backwards. Nothing has
    /// to be written.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] that [`begin`](Self::begin) would return.
    pub fn check(&mut self, bucket: usize, now: Now) -> Result<(), Refusal> {
        for timing in &mut self.timing {
            // Uptime went backwards: start the wait again from the new value.
            timing.origin_ms = timing.origin_ms.min(now.uptime_ms);
        }

        let (Some(own), Some(own_timing)) =
            (self.state.buckets.get(bucket), self.timing.get(bucket))
        else {
            return Err(Refusal::UnknownBucket);
        };
        let sum = self.global_failures();
        if let Some(reason) = self.lock_reason(own.failures, sum) {
            return Err(Refusal::Locked(reason));
        }

        let own_delay = if own.history_unknown {
            self.limits.bucket.longest_delay_ms()
        } else {
            self.limits.bucket.delay_after_ms(own.failures)
        };
        let own_wait = remaining_ms(own, own_timing, own_delay, now);

        let any_unknown = self.state.buckets.iter().any(|stored| stored.history_unknown);
        let global_delay = if any_unknown {
            self.limits.global.longest_delay_ms()
        } else {
            self.limits.global.delay_after_ms(sum)
        };
        let global_wait = self
            .state
            .buckets
            .iter()
            .zip(&self.timing)
            .map(|(stored, timing)| remaining_ms(stored, timing, global_delay, now))
            .max()
            .unwrap_or(0);

        if own_wait == 0 && global_wait == 0 {
            Ok(())
        } else if own_wait >= global_wait {
            Err(Refusal::Wait { remaining_ms: own_wait, scope: Scope::Bucket })
        } else {
            Err(Refusal::Wait { remaining_ms: global_wait, scope: Scope::Global })
        }
    }

    /// Asks for permission to check one credential in `bucket`.
    ///
    /// If allowed, the attempt is counted as failed at once, and the returned
    /// [`PendingWrite`] releases the [`Permit`] after the new state was stored.
    ///
    /// # Errors
    ///
    /// A [`Refusal`]. Nothing was counted and nothing needs to be written.
    pub fn begin(
        &mut self,
        bucket: usize,
        now: Now,
    ) -> Result<PendingWrite<'_, Permit>, Refusal> {
        self.check(bucket, now)?;
        let (Some(stored), Some(timing)) =
            (self.state.buckets.get_mut(bucket), self.timing.get_mut(bucket))
        else {
            return Err(Refusal::UnknownBucket);
        };
        stored.failures = stored.failures.saturating_add(1);
        stored.attempt_wall_ms = now.wall_ms;
        timing.origin_ms = now.uptime_ms;
        timing.carried_over = false;
        timing.begun = timing.begun.wrapping_add(1);
        let permit = Permit { bucket, begun: timing.begun, generation: self.generation };
        self.state.total_failures = self.state.total_failures.saturating_add(1);
        Ok(self.changed(permit))
    }

    /// Reports that the credential was correct.
    ///
    /// Clears the consecutive failures of the permit's bucket up to and
    /// including this attempt. Attempts in the same bucket that began later stay
    /// counted, and so do the failures of the other buckets. In the total, only
    /// this attempt is taken back.
    ///
    /// The crate does not know which account logged in. If accounts share a
    /// bucket, a success of one also clears the failures of the others.
    ///
    /// If the new state is not written, the attempt counts as failed after a
    /// reboot.
    ///
    /// # Errors
    ///
    /// [`StalePermit`] if there was an administrative reset since the permit was
    /// issued. Nothing is changed then.
    pub fn record_success(&mut self, permit: Permit) -> Result<PendingWrite<'_, ()>, StalePermit> {
        if permit.generation != self.generation {
            return Err(StalePermit);
        }
        let (Some(stored), Some(timing)) =
            (self.state.buckets.get_mut(permit.bucket), self.timing.get(permit.bucket))
        else {
            return Err(StalePermit);
        };
        let begun_later = timing.begun.wrapping_sub(permit.begun);
        stored.failures = stored.failures.min(begun_later);
        stored.history_unknown = false;
        if stored.failures == 0 {
            stored.attempt_wall_ms = None;
        }
        // A saturated total has lost count and stays saturated.
        if self.state.total_failures != u32::MAX {
            self.state.total_failures = self.state.total_failures.saturating_sub(1);
        }
        Ok(self.changed(()))
    }

    /// Clears all counters and locks and makes outstanding permits stale.
    ///
    /// Call it only after the administrator was authenticated by other means,
    /// for example physical access together with a separate credential. Changing
    /// the credential is no reason to call it.
    pub fn administrative_reset(&mut self) -> PendingWrite<'_, ()> {
        self.state = StoredState { sequence: self.state.sequence, ..StoredState::empty() };
        self.generation = self.generation.wrapping_add(1);
        self.changed(())
    }

    /// The current state as a record, for the first write after
    /// [`recover`](Self::recover).
    pub fn record(&self) -> Record {
        self.state.encode()
    }

    /// Consecutive failures in `bucket`, including attempts without a result
    /// yet, or `None` for an unknown bucket.
    #[must_use]
    pub fn failures(&self, bucket: usize) -> Option<u32> {
        self.state.buckets.get(bucket).map(|stored| stored.failures)
    }

    /// Failures since the last administrative reset, including attempts without
    /// a result yet. Successes do not clear them.
    #[must_use]
    pub fn total_failures(&self) -> u32 {
        self.state.total_failures
    }

    /// Consecutive failures of all buckets together.
    fn global_failures(&self) -> u32 {
        self.state
            .buckets
            .iter()
            .fold(0, |sum: u32, stored| sum.saturating_add(stored.failures))
    }

    fn lock_reason(&self, own: u32, sum: u32) -> Option<LockReason> {
        if self.state.locked {
            Some(LockReason::Recovery)
        } else if self.limits.total_locks_at(self.state.total_failures) {
            Some(LockReason::TotalLimit)
        } else if self.limits.bucket.locks_at(own) {
            Some(LockReason::BucketLimit)
        } else if self.limits.global.locks_at(sum) {
            Some(LockReason::GlobalLimit)
        } else {
            None
        }
    }

    /// Numbers a change and wraps it for writing.
    fn changed<T>(&mut self, outcome: T) -> PendingWrite<'_, T> {
        self.state.sequence = self.state.sequence.saturating_add(1);
        PendingWrite { record: self.state.encode(), outcome, _throttle: PhantomData }
    }
}

/// What is left of `delay_ms` since the last attempt in a bucket.
fn remaining_ms(stored: &StoredBucket, timing: &Timing, delay_ms: u64, now: Now) -> u64 {
    if stored.failures == 0 && !stored.history_unknown {
        return 0;
    }
    let mut elapsed_ms = now.uptime_ms.saturating_sub(timing.origin_ms);
    if timing.carried_over {
        if let (Some(then), Some(wall)) = (stored.attempt_wall_ms, now.wall_ms) {
            elapsed_ms = elapsed_ms.max(wall.saturating_sub(then));
        }
    }
    delay_ms.saturating_sub(elapsed_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Delays, Policy, MAX_BUCKETS};

    fn open_limits() -> Limits {
        let delays = Delays::Doubling { first_ms: 1_000, longest_ms: 8_000 };
        let policy = Policy::new(3, delays, None).unwrap();
        Limits::new(policy, policy)
    }

    #[test]
    fn counters_saturate() {
        let mut state = StoredState::<2>::empty();
        state.sequence = u64::MAX;
        state.total_failures = u32::MAX;
        state.buckets[0].failures = u32::MAX;
        state.buckets[1].failures = u32::MAX;
        let mut throttle = Throttle::restore(open_limits(), state, Now::uptime(0));

        let pending = throttle.begin(0, Now::uptime(8_000)).unwrap();
        assert_eq!(pending.record().sequence(), u64::MAX);
        let permit = pending.confirm_persisted();
        assert_eq!(throttle.failures(0), Some(u32::MAX));
        assert_eq!(throttle.total_failures(), u32::MAX);
        assert_eq!(
            throttle.check(0, Now::uptime(8_000)),
            Err(Refusal::Wait { remaining_ms: 8_000, scope: Scope::Bucket })
        );

        // A success clears the bucket, but a saturated total stays saturated.
        throttle.record_success(permit).unwrap().confirm_persisted();
        assert_eq!(throttle.failures(0), Some(0));
        assert_eq!(throttle.failures(1), Some(u32::MAX));
        assert_eq!(throttle.total_failures(), u32::MAX);
    }

    #[test]
    fn begun_counter_wraps() {
        let mut throttle: Throttle<1> =
            Throttle::recover(open_limits(), Recovery::FirstBoot, Now::uptime(0));
        throttle.timing[0].begun = u32::MAX;
        let first = throttle.begin(0, Now::uptime(0)).unwrap().confirm_persisted();
        assert_eq!(throttle.timing[0].begun, 0);
        let second = throttle.begin(0, Now::uptime(0)).unwrap().confirm_persisted();
        throttle.record_success(first).unwrap().confirm_persisted();
        assert_eq!(throttle.failures(0), Some(1));
        second.fail();
        assert_eq!(throttle.failures(0), Some(1));
    }

    #[test]
    fn permit_of_a_larger_throttle_is_refused() {
        let mut large: Throttle<MAX_BUCKETS> =
            Throttle::recover(open_limits(), Recovery::FirstBoot, Now::uptime(0));
        let mut small: Throttle<1> =
            Throttle::recover(open_limits(), Recovery::FirstBoot, Now::uptime(0));
        let permit = large.begin(7, Now::uptime(0)).unwrap().confirm_persisted();
        assert_eq!(small.record_success(permit).unwrap_err(), StalePermit);
        assert_eq!(small.record().sequence(), 0);
    }
}
