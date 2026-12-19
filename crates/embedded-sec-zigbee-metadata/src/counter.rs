//! Bounded per-source frame counter tracking.
//!
//! IEEE 802.15.4 and Zigbee NWK security rely on 32-bit frame counters that a
//! sender increases for every secured frame. A passive observer that sees a
//! counter that is equal to or lower than the last value seen for the same
//! source and key may be looking at a replayed frame, but equally at a device
//! that lost its counter state, a key change, or frames from two different
//! sniffers. Observations are therefore advisory.
//!
//! The table holds at most `N` sources. When it is full, the least recently
//! updated entry is evicted (deterministically: the first entry with the
//! smallest update tick). After a decrease, the table follows the new value so
//! that a device reset yields one observation rather than one per frame.
//! The update tick is a wrapping `u32`; after 2^32 observations the eviction
//! order may be briefly imprecise, which affects only which entry is evicted.

use crate::address::ExtendedAddress;

/// Who sent the counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CounterSource {
    /// Identified by an IEEE extended address.
    Extended(ExtendedAddress),
    /// Identified by a short address within a PAN (`0xFFFF` when the PAN is unknown).
    Short {
        /// PAN identifier.
        pan: u16,
        /// Short address.
        address: u16,
    },
}

/// Table key: source plus a key tag (key index or key sequence number, 0 when
/// absent) so that counters under different keys are tracked separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CounterKey {
    /// Sender.
    pub source: CounterSource,
    /// Key tag.
    pub key_tag: u8,
}

/// Result of recording one counter value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CounterObservation {
    /// First value seen for this key (or the table has capacity 0).
    First,
    /// Strictly greater than the last value.
    Increased,
    /// Equal to the last value.
    Repeated {
        /// Last value seen.
        previous: u32,
    },
    /// Lower than the last value.
    Decreased {
        /// Last value seen.
        previous: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    key: CounterKey,
    last: u32,
    touched: u32,
}

/// Fixed-capacity table of the last frame counter per [`CounterKey`].
///
/// RAM estimate: `N × size_of::<Option<Entry>>()` (≈ 32 bytes per entry on a
/// 32-bit target; estimate, not measured) plus 8 bytes.
#[derive(Debug, Clone)]
pub struct CounterTable<const N: usize> {
    entries: [Option<Entry>; N],
    tick: u32,
    evictions: u32,
}

impl<const N: usize> CounterTable<N> {
    /// Empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; N],
            tick: 0,
            evictions: 0,
        }
    }

    /// Number of tracked keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    /// Whether no key is tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.iter().all(Option::is_none)
    }

    /// Number of entries evicted because the table was full (saturating).
    #[must_use]
    pub const fn evictions(&self) -> u32 {
        self.evictions
    }

    /// Forget every entry.
    pub fn clear(&mut self) {
        *self = Self::new();
    }

    /// Record `counter` for `key` and classify it against the previous value.
    pub fn observe(&mut self, key: CounterKey, counter: u32) -> CounterObservation {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;

        for entry in self.entries.iter_mut().flatten() {
            if entry.key == key {
                let previous = entry.last;
                entry.touched = tick;
                return if counter > previous {
                    entry.last = counter;
                    CounterObservation::Increased
                } else if counter == previous {
                    CounterObservation::Repeated { previous }
                } else {
                    entry.last = counter;
                    CounterObservation::Decreased { previous }
                };
            }
        }

        let new_entry = Entry {
            key,
            last: counter,
            touched: tick,
        };
        if let Some(slot) = self.entries.iter_mut().find(|s| s.is_none()) {
            *slot = Some(new_entry);
            return CounterObservation::First;
        }

        let mut victim: Option<usize> = None;
        let mut oldest = u32::MAX;
        for (i, slot) in self.entries.iter().enumerate() {
            if let Some(e) = slot {
                if victim.is_none() || e.touched < oldest {
                    oldest = e.touched;
                    victim = Some(i);
                }
            }
        }
        if let Some(slot) = victim.and_then(|i| self.entries.get_mut(i)) {
            *slot = Some(new_entry);
            self.evictions = self.evictions.saturating_add(1);
        }
        CounterObservation::First
    }
}

impl<const N: usize> Default for CounterTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(address: u16) -> CounterKey {
        CounterKey {
            source: CounterSource::Short { pan: 0x1A2B, address },
            key_tag: 0,
        }
    }

    #[test]
    fn classifies_sequence() {
        let mut t = CounterTable::<4>::new();
        assert_eq!(t.observe(key(1), 10), CounterObservation::First);
        assert_eq!(t.observe(key(1), 11), CounterObservation::Increased);
        assert_eq!(t.observe(key(1), 11), CounterObservation::Repeated { previous: 11 });
        assert_eq!(t.observe(key(1), 3), CounterObservation::Decreased { previous: 11 });
        // Table follows the new value after a decrease.
        assert_eq!(t.observe(key(1), 4), CounterObservation::Increased);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn key_tag_separates_counters() {
        let mut t = CounterTable::<4>::new();
        let k0 = key(1);
        let k1 = CounterKey { key_tag: 1, ..k0 };
        assert_eq!(t.observe(k0, 100), CounterObservation::First);
        assert_eq!(t.observe(k1, 0), CounterObservation::First);
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn evicts_least_recently_updated() {
        let mut t = CounterTable::<2>::new();
        t.observe(key(1), 1);
        t.observe(key(2), 1);
        t.observe(key(1), 2); // key 1 now most recent
        assert_eq!(t.observe(key(3), 1), CounterObservation::First); // evicts key 2
        assert_eq!(t.evictions(), 1);
        assert_eq!(t.observe(key(1), 3), CounterObservation::Increased);
        assert_eq!(t.observe(key(2), 0), CounterObservation::First);
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn zero_capacity_never_stores() {
        let mut t = CounterTable::<0>::new();
        assert_eq!(t.observe(key(1), 1), CounterObservation::First);
        assert_eq!(t.observe(key(1), 1), CounterObservation::First);
        assert!(t.is_empty());
        assert_eq!(t.evictions(), 0);
    }

    #[test]
    fn extremes() {
        let mut t = CounterTable::<1>::new();
        t.observe(key(1), u32::MAX);
        assert_eq!(
            t.observe(key(1), u32::MAX),
            CounterObservation::Repeated { previous: u32::MAX }
        );
        assert_eq!(
            t.observe(key(1), 0),
            CounterObservation::Decreased { previous: u32::MAX }
        );
        t.clear();
        assert!(t.is_empty());
    }
}
