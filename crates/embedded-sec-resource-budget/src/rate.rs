//! Token-bucket rate limiter driven by a caller-supplied millisecond clock.

use crate::Error;

/// Integer token bucket: holds at most `capacity` tokens and gains one token
/// per `refill_interval_ms`. Starts full.
///
/// Time handling (all arithmetic in `u64`, overflow-free):
/// * Only whole intervals elapsed since the last refill point are converted to
///   tokens; the refill point advances by exactly those intervals, so partial
///   progress is kept and there is no drift.
/// * When the bucket is full the refill point is moved to `now` (no banking of
///   time beyond capacity).
/// * If `now_ms` is earlier than the refill point (clock went backwards), no
///   tokens are added and the refill point is unchanged.
///
/// ```rust
/// use embedded_sec_resource_budget::{Error, TokenBucket};
///
/// // At most 2 exports in a burst, then one per second.
/// let mut exports = TokenBucket::new(2, 1_000, 0)?;
/// exports.try_acquire(0, 1)?;
/// exports.try_acquire(10, 1)?;
/// // Refill point is still 0 ms (the bucket was full then): 1000 - 20 = 980.
/// assert_eq!(exports.try_acquire(20, 1), Err(Error::RateLimited { retry_after_ms: 980 }));
/// exports.try_acquire(1_000, 1)?;
/// # Ok::<(), Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TokenBucket {
    capacity: u32,
    tokens: u32,
    refill_interval_ms: u32,
    last_refill_ms: u64,
}

impl TokenBucket {
    /// Creates a full bucket.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] if `capacity` or `refill_interval_ms` is 0.
    pub const fn new(capacity: u32, refill_interval_ms: u32, now_ms: u64) -> Result<Self, Error> {
        if capacity == 0 || refill_interval_ms == 0 {
            return Err(Error::InvalidConfig);
        }
        Ok(Self {
            capacity,
            tokens: capacity,
            refill_interval_ms,
            last_refill_ms: now_ms,
        })
    }

    /// Takes `tokens` tokens if available.
    ///
    /// Requesting 0 tokens always succeeds (after a refill).
    ///
    /// # Errors
    ///
    /// [`Error::RequestExceedsCapacity`] if `tokens > capacity` (could never
    /// succeed); [`Error::RateLimited`] with an estimated wait otherwise. The
    /// bucket only changes by the refill in both cases.
    pub fn try_acquire(&mut self, now_ms: u64, tokens: u32) -> Result<(), Error> {
        if tokens > self.capacity {
            return Err(Error::RequestExceedsCapacity);
        }
        self.refill(now_ms);
        if tokens <= self.tokens {
            self.tokens -= tokens;
            return Ok(());
        }
        let deficit = u64::from(tokens - self.tokens);
        // deficit <= u32::MAX and interval <= u32::MAX: product < 2^64.
        let needed_ms = deficit.saturating_mul(u64::from(self.refill_interval_ms));
        let progress_ms = now_ms.saturating_sub(self.last_refill_ms);
        Err(Error::RateLimited {
            retry_after_ms: needed_ms.saturating_sub(progress_ms),
        })
    }

    /// Tokens available at `now_ms` (performs the refill).
    pub fn available(&mut self, now_ms: u64) -> u32 {
        self.refill(now_ms);
        self.tokens
    }

    /// Maximum number of tokens.
    #[must_use]
    pub const fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Milliseconds per token.
    #[must_use]
    pub const fn refill_interval_ms(&self) -> u32 {
        self.refill_interval_ms
    }

    fn refill(&mut self, now_ms: u64) {
        let Some(elapsed) = now_ms.checked_sub(self.last_refill_ms) else {
            return; // clock went backwards
        };
        let interval = u64::from(self.refill_interval_ms); // >= 1
        let intervals = elapsed / interval;
        if intervals > 0 {
            let missing = u64::from(self.capacity - self.tokens);
            let add = intervals.min(missing);
            // add <= capacity - tokens, so the sum fits in u32.
            self.tokens = self
                .tokens
                .saturating_add(u32::try_from(add).unwrap_or(u32::MAX))
                .min(self.capacity);
            // intervals * interval <= elapsed, so neither step overflows.
            self.last_refill_ms = self
                .last_refill_ms
                .saturating_add(intervals.saturating_mul(interval));
        }
        if self.tokens == self.capacity {
            self.last_refill_ms = now_ms;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_config() {
        assert_eq!(TokenBucket::new(0, 10, 0), Err(Error::InvalidConfig));
        assert_eq!(TokenBucket::new(1, 0, 0), Err(Error::InvalidConfig));
    }

    #[test]
    fn starts_full_and_drains() {
        let mut b = TokenBucket::new(3, 100, 0).unwrap();
        assert_eq!(b.available(0), 3);
        b.try_acquire(0, 3).unwrap();
        assert_eq!(
            b.try_acquire(0, 1),
            Err(Error::RateLimited { retry_after_ms: 100 })
        );
        b.try_acquire(0, 0).unwrap();
    }

    #[test]
    fn refill_keeps_partial_progress() {
        let mut b = TokenBucket::new(5, 100, 0).unwrap();
        b.try_acquire(0, 5).unwrap();
        // 250 ms -> 2 tokens, refill point at 200 (50 ms progress kept).
        assert_eq!(b.available(250), 2);
        // 50 more ms complete the third token.
        assert_eq!(b.available(300), 3);
        assert_eq!(
            b.try_acquire(310, 5),
            Err(Error::RateLimited { retry_after_ms: 190 })
        );
    }

    #[test]
    fn refill_is_capped_and_huge_jumps_are_safe() {
        let mut b = TokenBucket::new(4, 1, 0).unwrap();
        b.try_acquire(0, 4).unwrap();
        assert_eq!(b.available(u64::MAX), 4);
        b.try_acquire(u64::MAX, 4).unwrap();
        assert!(b.try_acquire(u64::MAX, 1).is_err());
    }

    #[test]
    fn backwards_clock_adds_nothing() {
        let mut b = TokenBucket::new(2, 100, 1_000).unwrap();
        b.try_acquire(1_000, 2).unwrap();
        assert_eq!(b.available(500), 0);
        assert_eq!(b.available(1_099), 0);
        assert_eq!(b.available(1_100), 1);
    }

    #[test]
    fn request_above_capacity() {
        let mut b = TokenBucket::new(2, 100, 0).unwrap();
        assert_eq!(b.try_acquire(0, 3), Err(Error::RequestExceedsCapacity));
        assert_eq!(b.available(0), 2);
    }

    #[test]
    fn max_interval_and_capacity() {
        let mut b = TokenBucket::new(u32::MAX, u32::MAX, 0).unwrap();
        b.try_acquire(0, u32::MAX).unwrap();
        assert_eq!(
            b.try_acquire(0, u32::MAX),
            Err(Error::RateLimited {
                retry_after_ms: u64::from(u32::MAX) * u64::from(u32::MAX)
            })
        );
    }
}
