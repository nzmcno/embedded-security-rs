//! Delay and lockout policies, and the number of guesses they leave.

use crate::PolicyError;

/// Shortest first delay a policy may use, in milliseconds.
///
/// A shorter one would hardly slow an attacker down and would still cost a
/// flash write per attempt.
pub const MIN_DELAY_MS: u64 = 1_000;

/// Largest number of attempts a policy may allow without any delay.
///
/// NIST SP 800-63B-4, section 3.2.2 allows at most 100 consecutive failed
/// attempts in total.
pub const MAX_FREE_ATTEMPTS: u32 = 100;

/// How the delay grows after the free attempts are used up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Delays {
    /// `first_ms`, then twice as long after each further failure, up to
    /// `longest_ms`.
    Doubling {
        /// Delay after the last free attempt has failed.
        first_ms: u64,
        /// Upper limit.
        longest_ms: u64,
    },
    /// Delays in milliseconds, in order. The last one repeats.
    Table(&'static [u64]),
}

impl Delays {
    /// Delay number `step`, starting at zero.
    fn at(&self, step: u32) -> u64 {
        match *self {
            Self::Doubling { first_ms, longest_ms } => {
                let factor = 1u64.checked_shl(step).unwrap_or(u64::MAX);
                first_ms.saturating_mul(factor).min(longest_ms)
            }
            Self::Table(table) => usize::try_from(step)
                .ok()
                .and_then(|index| table.get(index))
                .copied()
                .unwrap_or_else(|| self.longest()),
        }
    }

    /// The delay that is reached in the end.
    fn longest(&self) -> u64 {
        match *self {
            Self::Doubling { longest_ms, .. } => longest_ms,
            // `Policy::new` rejects an empty table.
            Self::Table(table) => table.last().copied().unwrap_or(u64::MAX),
        }
    }

    const fn validate(&self) -> Result<(), PolicyError> {
        match *self {
            Self::Doubling { first_ms, longest_ms } => {
                if first_ms < MIN_DELAY_MS {
                    return Err(PolicyError::DelayTooShort);
                }
                if longest_ms < first_ms {
                    return Err(PolicyError::DelaysDecrease);
                }
            }
            Self::Table(table) => {
                if table.is_empty() || table[0] < MIN_DELAY_MS {
                    return Err(PolicyError::DelayTooShort);
                }
                let mut index = 1;
                while index < table.len() {
                    if table[index] < table[index - 1] {
                        return Err(PolicyError::DelaysDecrease);
                    }
                    index += 1;
                }
            }
        }
        Ok(())
    }
}

/// How consecutive failures are slowed down and, optionally, locked out.
///
/// ```
/// use embedded_sec_auth_throttle::{Delays, Policy, PolicyError};
///
/// const PANEL: Result<Policy, PolicyError> =
///     Policy::new(3, Delays::Table(&[10_000, 60_000, 600_000]), Some(20));
/// let panel = PANEL?;
/// assert_eq!(panel.delay_after_ms(2), 0);
/// assert_eq!(panel.delay_after_ms(3), 10_000);
/// assert_eq!(panel.delay_after_ms(9), 600_000);
/// # Ok::<(), PolicyError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Policy {
    free_attempts: u32,
    delays: Delays,
    lockout_after: Option<u32>,
}

impl Policy {
    /// For a login that can be reached over a network: five free attempts, then
    /// 30 seconds doubling up to one hour, locked after 100 consecutive
    /// failures.
    ///
    /// 100 is the upper limit of NIST SP 800-63B-4, section 3.2.2, which also
    /// gives 30 seconds up to an hour as an example of growing waits.
    pub const ONLINE_GUESSING: Self = Self {
        free_attempts: 5,
        delays: Delays::Doubling { first_ms: 30_000, longest_ms: 3_600_000 },
        lockout_after: Some(100),
    };

    /// For a short PIN checked on the device: three free attempts, then 30
    /// seconds doubling up to one hour, locked after 10 consecutive failures.
    ///
    /// 10 is the upper limit of NIST SP 800-63B-4, section 3.2.10, for
    /// activation secrets. It applies to the PIN, not to the bucket: if several
    /// buckets check the same PIN, use this policy as the global one as well.
    pub const LOCAL_PIN: Self = Self {
        free_attempts: 3,
        delays: Delays::Doubling { first_ms: 30_000, longest_ms: 3_600_000 },
        lockout_after: Some(10),
    };

    /// Builds a policy.
    ///
    /// The first `free_attempts` attempts need no wait. After `lockout_after`
    /// consecutive failures no attempt is allowed until an administrative
    /// reset; `None` means delays only.
    ///
    /// # Errors
    ///
    /// Rejects policies that would never delay or that contradict themselves,
    /// see [`PolicyError`].
    pub const fn new(
        free_attempts: u32,
        delays: Delays,
        lockout_after: Option<u32>,
    ) -> Result<Self, PolicyError> {
        if free_attempts == 0 || free_attempts > MAX_FREE_ATTEMPTS {
            return Err(PolicyError::FreeAttemptsOutOfRange);
        }
        if let Err(error) = delays.validate() {
            return Err(error);
        }
        if let Some(limit) = lockout_after {
            if limit <= free_attempts {
                return Err(PolicyError::LockoutBeforeDelay);
            }
        }
        Ok(Self { free_attempts, delays, lockout_after })
    }

    /// Wait between attempt number `failures` and the next one, in
    /// milliseconds, if all of them failed. Does not consider the lockout.
    #[must_use]
    pub fn delay_after_ms(&self, failures: u32) -> u64 {
        failures.checked_sub(self.free_attempts).map_or(0, |step| self.delays.at(step))
    }

    /// The longest delay of this policy, in milliseconds.
    #[must_use]
    pub fn longest_delay_ms(&self) -> u64 {
        self.delays.longest()
    }

    /// `true` if `failures` consecutive failures reach the lockout.
    pub(crate) fn locks_at(&self, failures: u32) -> bool {
        self.lockout_after.is_some_and(|limit| failures >= limit)
    }

    /// How many guesses an attacker can make within `horizon_ms`, starting
    /// without failures and never succeeding.
    ///
    /// Use it to judge a PIN length: the chance to guess a random PIN of `d`
    /// digits is this number divided by 10 to the power of `d`. Every success of
    /// the owner in the same bucket starts a new count.
    ///
    /// ```
    /// use embedded_sec_auth_throttle::Policy;
    ///
    /// const DAY_MS: u64 = 24 * 60 * 60 * 1_000;
    /// let guesses = Policy::ONLINE_GUESSING.guesses_within(DAY_MS);
    /// assert_eq!(guesses, 34);
    /// // One in 294 for a random PIN of four digits, one in 29411 for six.
    /// assert_eq!(10u64.pow(4) / guesses, 294);
    /// assert_eq!(10u64.pow(6) / guesses, 29_411);
    /// ```
    #[must_use]
    pub fn guesses_within(&self, horizon_ms: u64) -> u64 {
        let longest = self.longest_delay_ms();
        let mut guesses = u64::from(self.free_attempts);
        let mut left_ms = horizon_ms;
        let mut step = 0;
        // Ends after at most 64 doublings or at the last table entry.
        loop {
            let delay = self.delays.at(step);
            if delay >= longest {
                // `longest` is at least `MIN_DELAY_MS`.
                guesses = guesses.saturating_add(left_ms.checked_div(longest).unwrap_or(0));
                break;
            }
            let Some(rest) = left_ms.checked_sub(delay) else {
                break;
            };
            left_ms = rest;
            guesses += 1;
            step += 1;
        }
        self.lockout_after.map_or(guesses, |limit| guesses.min(u64::from(limit)))
    }
}

/// The limits of a [`Throttle`](crate::Throttle): one policy that every bucket
/// follows on its own, one global policy, and an optional total.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    pub(crate) bucket: Policy,
    pub(crate) global: Policy,
    total: Option<u32>,
}

impl Limits {
    /// Combines a policy per bucket with a global policy.
    ///
    /// The global policy is applied to the sum of the consecutive failures of
    /// all buckets. Without it, an attacker who can choose the bucket gets the
    /// bucket's guesses once per bucket. Its delays also hold up the owner on
    /// every other bucket, so keep them short, and its lockout locks everybody
    /// out.
    ///
    /// A success takes only its own bucket out of the sum. Failures in a bucket
    /// where nobody can succeed, such as one for unknown user names, stay in it
    /// until an administrative reset and in the end reach a global lockout. Use
    /// a global policy without lockout then.
    #[must_use]
    pub const fn new(bucket: Policy, global: Policy) -> Self {
        Self { bucket, global, total: None }
    }

    /// Locks after `failures` failures in total, counted since the last
    /// administrative reset. Successes do not clear this count, so the owner's
    /// own typing errors use it up as well. Reaching it locks every bucket, which
    /// an attacker can do on purpose.
    ///
    /// # Errors
    ///
    /// [`PolicyError::LockoutBeforeDelay`] if the limit is not above the free
    /// attempts of the bucket policy.
    pub const fn with_total_limit(self, failures: u32) -> Result<Self, PolicyError> {
        if failures <= self.bucket.free_attempts {
            return Err(PolicyError::LockoutBeforeDelay);
        }
        Ok(Self { bucket: self.bucket, global: self.global, total: Some(failures) })
    }

    /// `true` if `failures` failures in total reach the total limit.
    pub(crate) fn total_locks_at(&self, failures: u32) -> bool {
        self.total.is_some_and(|limit| failures >= limit)
    }

    /// Upper bound for the number of guesses within `horizon_ms` by an attacker
    /// who can use all `buckets` buckets, starting without failures and without
    /// any success in between.
    ///
    /// ```
    /// use embedded_sec_auth_throttle::Limits;
    ///
    /// const DAY_MS: u64 = 24 * 60 * 60 * 1_000;
    /// let limits = Limits::default();
    /// assert_eq!(limits.guesses_within(1, DAY_MS), 34);
    /// assert_eq!(limits.guesses_within(2, DAY_MS), 68);
    /// assert_eq!(limits.guesses_within(8, DAY_MS), 100);
    /// ```
    #[must_use]
    pub fn guesses_within(&self, buckets: usize, horizon_ms: u64) -> u64 {
        let buckets = u64::try_from(buckets).unwrap_or(u64::MAX);
        let guesses = self
            .bucket
            .guesses_within(horizon_ms)
            .saturating_mul(buckets)
            .min(self.global.guesses_within(horizon_ms));
        self.total.map_or(guesses, |limit| guesses.min(u64::from(limit)))
    }
}

impl Default for Limits {
    /// [`Policy::ONLINE_GUESSING`] per bucket. Globally ten free attempts, then
    /// 30 seconds, then one minute after every failure, and a lockout after 100
    /// consecutive failures, because the buckets may share one credential. No
    /// total limit.
    fn default() -> Self {
        Self::new(
            Policy::ONLINE_GUESSING,
            Policy {
                free_attempts: 10,
                delays: Delays::Doubling { first_ms: 30_000, longest_ms: 60_000 },
                lockout_after: Some(100),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn doubling(first_ms: u64, longest_ms: u64) -> Delays {
        Delays::Doubling { first_ms, longest_ms }
    }

    #[test]
    fn presets_pass_their_own_validation() {
        for policy in [
            Policy::ONLINE_GUESSING,
            Policy::LOCAL_PIN,
            Limits::default().bucket,
            Limits::default().global,
        ] {
            assert_eq!(
                Policy::new(policy.free_attempts, policy.delays, policy.lockout_after),
                Ok(policy)
            );
        }
    }

    #[test]
    fn large_steps_stay_at_the_longest_delay() {
        let delays = doubling(1_000, u64::MAX);
        assert_eq!(delays.at(0), 1_000);
        assert_eq!(delays.at(1), 2_000);
        // 1000 * 2^63 and every shift beyond the width saturate.
        assert_eq!(delays.at(63), u64::MAX);
        assert_eq!(delays.at(64), u64::MAX);
        assert_eq!(delays.at(u32::MAX), u64::MAX);
        assert_eq!(Delays::Table(&[1_000, 5_000]).at(u32::MAX), 5_000);
    }

    #[test]
    fn lockout_and_total_thresholds() {
        let policy = Policy::new(1, doubling(1_000, 1_000), Some(2)).unwrap();
        assert!(!policy.locks_at(1));
        assert!(policy.locks_at(2));
        assert!(policy.locks_at(u32::MAX));

        let open = Policy::new(1, doubling(1_000, 1_000), None).unwrap();
        assert!(!open.locks_at(u32::MAX));

        let limits = Limits::new(open, open);
        assert!(!limits.total_locks_at(u32::MAX));
        let limits = limits.with_total_limit(7).unwrap();
        assert!(!limits.total_locks_at(6));
        assert!(limits.total_locks_at(7));
    }
}
