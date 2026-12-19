//! Bucketed sliding-window counter driven by caller-supplied time.

/// Number of time buckets a sliding window is divided into.
///
/// A query covers the bucket containing `now_ms` plus the
/// `WINDOW_BUCKETS - 1` preceding buckets.
pub const WINDOW_BUCKETS: usize = 8;

/// `WINDOW_BUCKETS` as `u64` for index arithmetic.
const BUCKETS_U64: u64 = WINDOW_BUCKETS as u64;

/// Per-channel ring of bucket counts.
///
/// Slot `i` holds the count for absolute bucket index `epoch[i]`, where the
/// absolute index of time `t` is `t / bucket_ms` and `i = index % 8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WindowCounter {
    counts: [u32; WINDOW_BUCKETS],
    epochs: [u64; WINDOW_BUCKETS],
}

/// Slot of absolute bucket index `index` (always `< WINDOW_BUCKETS`).
fn slot_of(index: u64) -> usize {
    usize::try_from(index % BUCKETS_U64).unwrap_or(0)
}

impl WindowCounter {
    pub(crate) const fn new() -> Self {
        Self {
            counts: [0; WINDOW_BUCKETS],
            epochs: [0; WINDOW_BUCKETS],
        }
    }

    /// Counts one event at `timestamp_ms`. `bucket_ms` must be non-zero
    /// (a zero value counts nothing).
    ///
    /// An event whose bucket was already overwritten by a newer bucket in the
    /// same slot is not counted.
    pub(crate) fn record(&mut self, timestamp_ms: u64, bucket_ms: u64) {
        let Some(index) = timestamp_ms.checked_div(bucket_ms) else {
            return;
        };
        let slot = slot_of(index);
        let (Some(epoch), Some(count)) = (self.epochs.get_mut(slot), self.counts.get_mut(slot))
        else {
            return;
        };
        if *epoch == index {
            *count = count.saturating_add(1);
        } else if *epoch < index || *count == 0 {
            *epoch = index;
            *count = 1;
        }
        // else: older than the slot's bucket; outside retained history.
    }

    /// Events in the bucket containing `now_ms` and the preceding
    /// `WINDOW_BUCKETS - 1` buckets. Buckets after `now_ms` are excluded.
    pub(crate) fn count(&self, now_ms: u64, bucket_ms: u64) -> u32 {
        let Some(now_index) = now_ms.checked_div(bucket_ms) else {
            return 0;
        };
        self.epochs
            .iter()
            .zip(self.counts.iter())
            .filter(|(epoch, _)| **epoch <= now_index && now_index - **epoch < BUCKETS_U64)
            .fold(0u32, |acc, (_, &c)| acc.saturating_add(c))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_within_window_and_expires() {
        // bucket_ms = 1000: window covers 8 buckets.
        let mut w = WindowCounter::new();
        w.record(0, 1000);
        w.record(500, 1000);
        w.record(7_999, 1000);
        assert_eq!(w.count(7_999, 1000), 3);
        // now in bucket 8: bucket 0 is now 8 buckets old and drops out.
        assert_eq!(w.count(8_000, 1000), 1);
        // now in bucket 14: 14 - 7 = 7 < 8, bucket 7 still included;
        // now in bucket 15: 15 - 7 = 8, excluded.
        assert_eq!(w.count(14_999, 1000), 1);
        assert_eq!(w.count(15_000, 1000), 0);
    }

    #[test]
    fn future_events_are_excluded_from_query() {
        let mut w = WindowCounter::new();
        w.record(5_000, 1000);
        assert_eq!(w.count(4_999, 1000), 0);
        assert_eq!(w.count(5_000, 1000), 1);
    }

    #[test]
    fn slot_reuse_resets_count() {
        let mut w = WindowCounter::new();
        w.record(1_000, 1000); // bucket 1, slot 1
        w.record(9_000, 1000); // bucket 9, slot 1 -> replaces
        assert_eq!(w.count(9_000, 1000), 1);
        // A late event for bucket 1 cannot be stored any more.
        w.record(1_500, 1000);
        assert_eq!(w.count(9_000, 1000), 1);
    }

    #[test]
    fn zero_bucket_is_ignored() {
        let mut w = WindowCounter::new();
        w.record(10, 0);
        assert_eq!(w.count(10, 0), 0);
        assert_eq!(w.count(10, 1), 0);
    }

    #[test]
    fn extreme_timestamps_do_not_panic() {
        let mut w = WindowCounter::new();
        w.record(u64::MAX, 1);
        w.record(0, 1);
        assert_eq!(w.count(u64::MAX, 1), 1);
        assert_eq!(w.count(0, 1), 1);
    }
}
