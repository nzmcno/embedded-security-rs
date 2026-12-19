//! Bounded state: last FCnt per DevAddr/stream and recent DevNonces per DevEUI.
//!
//! Both tables have fixed capacity (const generics) and evict the least
//! recently updated entry when full. The update tick is a wrapping `u32`; after
//! 2^32 observations the eviction order may be briefly imprecise.
//!
//! Observations are advisory. A frame counter that does not move forward may
//! be a replayed frame or an end device that reset its counters (ABP devices
//! without persistent storage, rejoin); a reused DevNonce may be a replayed
//! join-request or a device that lost its nonce state.

use crate::ids::{DevAddr, Eui64};

/// Which frame counter a data message advances.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FcntStream {
    /// FCntUp.
    Uplink,
    /// LoRaWAN 1.0.x single downlink counter (FCntDown).
    Downlink,
    /// LoRaWAN 1.1 NFCntDown (FPort 0 or absent).
    NetworkDownlink,
    /// LoRaWAN 1.1 AFCntDown (FPort > 0).
    ApplicationDownlink,
}

/// Classification of a 16-bit FCnt against the last value for the same stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FcntObservation {
    /// First value seen (or capacity 0).
    First,
    /// Advanced by 1..=`max_gap` (modulo 2^16, so 16-bit rollover is normal).
    Increased,
    /// Same value as last time.
    Repeated {
        /// Last value seen.
        previous: u16,
    },
    /// Moved backwards (lower value, not explainable as a rollover within `max_gap`).
    Decreased {
        /// Last value seen.
        previous: u16,
    },
    /// Moved forward by more than `max_gap` (lost frames, or an old frame from
    /// before a rollover; ambiguous with 16-bit counters).
    Jumped {
        /// Last value seen.
        previous: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FcntEntry {
    dev_addr: DevAddr,
    stream: FcntStream,
    last: u16,
    touched: u32,
}

/// Fixed-capacity last-FCnt table.
///
/// RAM estimate: `D × 16` bytes (estimate, not measured) plus 8 bytes.
#[derive(Debug, Clone)]
pub struct FcntTable<const D: usize> {
    entries: [Option<FcntEntry>; D],
    tick: u32,
    evictions: u32,
}

fn lru_index<T, F: Fn(&T) -> u32>(slots: &[Option<T>], touched: F) -> Option<usize> {
    let mut victim: Option<usize> = None;
    let mut oldest = u32::MAX;
    for (i, slot) in slots.iter().enumerate() {
        if let Some(e) = slot {
            let t = touched(e);
            if victim.is_none() || t < oldest {
                oldest = t;
                victim = Some(i);
            }
        }
    }
    victim
}

impl<const D: usize> FcntTable<D> {
    /// Empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; D],
            tick: 0,
            evictions: 0,
        }
    }

    /// Number of tracked streams.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    /// Whether empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.iter().all(Option::is_none)
    }

    /// Evictions so far (saturating).
    #[must_use]
    pub const fn evictions(&self) -> u32 {
        self.evictions
    }

    /// Forget everything.
    pub fn clear(&mut self) {
        *self = Self::new();
    }

    /// Record `fcnt` for (`dev_addr`, `stream`). `max_gap` bounds what counts
    /// as a normal forward step (LoRaWAN 1.0.x used MAX_FCNT_GAP = 16384).
    pub fn observe(&mut self, dev_addr: DevAddr, stream: FcntStream, fcnt: u16, max_gap: u16) -> FcntObservation {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        for e in self.entries.iter_mut().flatten() {
            if e.dev_addr == dev_addr && e.stream == stream {
                let previous = e.last;
                e.touched = tick;
                let delta = fcnt.wrapping_sub(previous);
                if delta == 0 {
                    return FcntObservation::Repeated { previous };
                }
                e.last = fcnt;
                return if delta <= max_gap {
                    FcntObservation::Increased
                } else if fcnt < previous {
                    FcntObservation::Decreased { previous }
                } else {
                    FcntObservation::Jumped { previous }
                };
            }
        }
        let entry = FcntEntry {
            dev_addr,
            stream,
            last: fcnt,
            touched: tick,
        };
        if let Some(slot) = self.entries.iter_mut().find(|s| s.is_none()) {
            *slot = Some(entry);
            return FcntObservation::First;
        }
        if let Some(slot) = lru_index(&self.entries, |e| e.touched).and_then(|i| self.entries.get_mut(i)) {
            *slot = Some(entry);
            self.evictions = self.evictions.saturating_add(1);
        }
        FcntObservation::First
    }
}

impl<const D: usize> Default for FcntTable<D> {
    fn default() -> Self {
        Self::new()
    }
}

/// Classification of a DevNonce against the recent window for a DevEUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NonceObservation {
    /// First join-request seen for this DevEUI (or capacity 0).
    First,
    /// Not in the recent window.
    New,
    /// Present in the recent window.
    Reused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NonceEntry<const W: usize> {
    dev_eui: Eui64,
    nonces: [u16; W],
    filled: usize,
    next: usize,
    touched: u32,
}

impl<const W: usize> NonceEntry<W> {
    fn contains(&self, nonce: u16) -> bool {
        self.nonces.iter().take(self.filled).any(|&n| n == nonce)
    }

    fn push(&mut self, nonce: u16) {
        if let Some(slot) = self.nonces.get_mut(self.next) {
            *slot = nonce;
            self.next = self.next.saturating_add(1);
            if self.next >= W {
                self.next = 0;
            }
            if self.filled < W {
                self.filled = self.filled.saturating_add(1);
            }
        }
    }
}

/// Fixed-capacity table of the last `W` DevNonces for up to `E` DevEUIs.
///
/// RAM estimate: `E × (2 W + 24)` bytes (estimate, not measured) plus 8 bytes.
#[derive(Debug, Clone)]
pub struct DevNonceTable<const E: usize, const W: usize> {
    entries: [Option<NonceEntry<W>>; E],
    tick: u32,
    evictions: u32,
}

impl<const E: usize, const W: usize> DevNonceTable<E, W> {
    /// Empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; E],
            tick: 0,
            evictions: 0,
        }
    }

    /// Number of tracked DevEUIs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    /// Whether empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.iter().all(Option::is_none)
    }

    /// Evictions so far (saturating).
    #[must_use]
    pub const fn evictions(&self) -> u32 {
        self.evictions
    }

    /// Forget everything.
    pub fn clear(&mut self) {
        *self = Self::new();
    }

    /// Record `nonce` for `dev_eui`.
    pub fn observe(&mut self, dev_eui: Eui64, nonce: u16) -> NonceObservation {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        for e in self.entries.iter_mut().flatten() {
            if e.dev_eui == dev_eui {
                e.touched = tick;
                if e.contains(nonce) {
                    return NonceObservation::Reused;
                }
                e.push(nonce);
                return NonceObservation::New;
            }
        }
        let mut entry = NonceEntry {
            dev_eui,
            nonces: [0u16; W],
            filled: 0,
            next: 0,
            touched: tick,
        };
        entry.push(nonce);
        if let Some(slot) = self.entries.iter_mut().find(|s| s.is_none()) {
            *slot = Some(entry);
            return NonceObservation::First;
        }
        if let Some(slot) = lru_index(&self.entries, |e| e.touched).and_then(|i| self.entries.get_mut(i)) {
            *slot = Some(entry);
            self.evictions = self.evictions.saturating_add(1);
        }
        NonceObservation::First
    }
}

impl<const E: usize, const W: usize> Default for DevNonceTable<E, W> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: DevAddr = DevAddr::new(0x2601_0203);
    const GAP: u16 = 16384;

    #[test]
    fn fcnt_classification() {
        let mut t = FcntTable::<4>::new();
        assert_eq!(t.observe(A, FcntStream::Uplink, 10, GAP), FcntObservation::First);
        assert_eq!(t.observe(A, FcntStream::Uplink, 11, GAP), FcntObservation::Increased);
        assert_eq!(
            t.observe(A, FcntStream::Uplink, 11, GAP),
            FcntObservation::Repeated { previous: 11 }
        );
        assert_eq!(
            t.observe(A, FcntStream::Uplink, 0, GAP),
            FcntObservation::Decreased { previous: 11 }
        );
        // Table follows the new value.
        assert_eq!(t.observe(A, FcntStream::Uplink, 1, GAP), FcntObservation::Increased);
        // Forward jump beyond the gap.
        assert_eq!(
            t.observe(A, FcntStream::Uplink, 30000, GAP),
            FcntObservation::Jumped { previous: 1 }
        );
        // Downlink stream is independent.
        assert_eq!(t.observe(A, FcntStream::Downlink, 0, GAP), FcntObservation::First);
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn fcnt_16_bit_rollover_is_normal() {
        let mut t = FcntTable::<1>::new();
        t.observe(A, FcntStream::Uplink, 0xFFFE, GAP);
        // 0xFFFE -> 0x0001: delta = 3 (mod 2^16).
        assert_eq!(t.observe(A, FcntStream::Uplink, 0x0001, GAP), FcntObservation::Increased);
    }

    #[test]
    fn fcnt_eviction_and_zero_capacity() {
        let mut t = FcntTable::<1>::new();
        t.observe(A, FcntStream::Uplink, 1, GAP);
        let b = DevAddr::new(0x2601_0204);
        assert_eq!(t.observe(b, FcntStream::Uplink, 1, GAP), FcntObservation::First);
        assert_eq!(t.evictions(), 1);
        assert_eq!(t.observe(A, FcntStream::Uplink, 1, GAP), FcntObservation::First);

        let mut z = FcntTable::<0>::new();
        assert_eq!(z.observe(A, FcntStream::Uplink, 1, GAP), FcntObservation::First);
        assert!(z.is_empty());
    }

    #[test]
    fn nonce_window() {
        let eui = Eui64::new(0x0200_0000_0000_0001);
        let mut t = DevNonceTable::<2, 3>::new();
        assert_eq!(t.observe(eui, 1), NonceObservation::First);
        assert_eq!(t.observe(eui, 2), NonceObservation::New);
        assert_eq!(t.observe(eui, 1), NonceObservation::Reused);
        assert_eq!(t.observe(eui, 3), NonceObservation::New);
        // Window of 3 now holds 1, 2, 3; adding 4 overwrites 1.
        assert_eq!(t.observe(eui, 4), NonceObservation::New);
        assert_eq!(t.observe(eui, 1), NonceObservation::New);
        assert_eq!(t.observe(eui, 4), NonceObservation::Reused);
    }

    #[test]
    fn nonce_zero_window_and_eviction() {
        let a = Eui64::new(0x0200_0000_0000_0001);
        let b = Eui64::new(0x0200_0000_0000_0002);
        let c = Eui64::new(0x0200_0000_0000_0003);
        let mut w0 = DevNonceTable::<2, 0>::new();
        assert_eq!(w0.observe(a, 1), NonceObservation::First);
        assert_eq!(w0.observe(a, 1), NonceObservation::New);

        let mut t = DevNonceTable::<2, 4>::new();
        t.observe(a, 1);
        t.observe(b, 1);
        t.observe(a, 2);
        assert_eq!(t.observe(c, 1), NonceObservation::First); // evicts b
        assert_eq!(t.evictions(), 1);
        assert_eq!(t.observe(a, 2), NonceObservation::Reused);
        assert_eq!(t.len(), 2);
        t.clear();
        assert!(t.is_empty());
    }
}
