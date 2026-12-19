//! Level (zero) crossings and hysteresis threshold events.

use crate::error::Error;
use crate::sample::Sample;

/// Counts crossings of a fixed level (zero by default).
///
/// A crossing is counted when a sample lies strictly on the other side of the
/// level than the most recent off-level sample. Samples exactly equal to the
/// level are ignored (they neither count nor reset the side), so `1, 0, -1`
/// is one crossing and `1, 0, 1` is none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LevelCrossings {
    level: i64,
    last_above: Option<bool>,
    crossings: u64,
}

impl LevelCrossings {
    /// Counter for crossings of `level`.
    #[must_use]
    pub const fn new(level: i64) -> Self {
        Self {
            level,
            last_above: None,
            crossings: 0,
        }
    }

    /// Counter for zero crossings.
    #[must_use]
    pub const fn zero() -> Self {
        Self::new(0)
    }

    /// Processes one sample; returns `true` if it completed a crossing.
    pub fn push<S: Sample>(&mut self, sample: S) -> bool {
        let x = sample.to_i64();
        if x == self.level {
            return false;
        }
        let above = x > self.level;
        let crossed = matches!(self.last_above, Some(prev) if prev != above);
        if crossed {
            self.crossings = self.crossings.saturating_add(1);
        }
        self.last_above = Some(above);
        crossed
    }

    /// Processes every sample of `samples`.
    pub fn push_slice<S: Sample>(&mut self, samples: &[S]) {
        for &s in samples {
            self.push(s);
        }
    }

    /// Crossings counted so far (saturating).
    #[must_use]
    pub const fn count(&self) -> u64 {
        self.crossings
    }

    /// The level being monitored.
    #[must_use]
    pub const fn level(&self) -> i64 {
        self.level
    }

    /// Clears the count and the remembered side.
    pub fn reset(&mut self) {
        self.last_above = None;
        self.crossings = 0;
    }
}

/// Direction of a hysteresis threshold event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Edge {
    /// The signal rose to or above the high threshold from the low state.
    Rising,
    /// The signal fell to or below the low threshold from the high state.
    Falling,
}

/// One hysteresis event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CrossingEvent {
    /// Direction of the transition.
    pub edge: Edge,
    /// Caller-supplied timestamp or sample index of the triggering sample.
    pub at: u64,
    /// The triggering sample value.
    pub value: i64,
}

/// State of a [`HysteresisDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HysteresisState {
    /// No sample has yet reached either threshold.
    Unknown,
    /// Last threshold reached was the low one.
    Low,
    /// Last threshold reached was the high one.
    High,
}

/// Threshold detector with hysteresis (Schmitt-trigger behaviour).
///
/// - From `Low`, a sample `>= high` emits [`Edge::Rising`] and enters `High`.
/// - From `High`, a sample `<= low` emits [`Edge::Falling`] and enters `Low`.
/// - From `Unknown`, the first sample at or beyond a threshold sets the state
///   **without** an event (there is no prior state to transition from).
/// - Samples strictly between the thresholds never change the state, so noise
///   smaller than `high - low` cannot cause chatter.
///
/// Timestamps (`at`) are supplied by the caller; the detector never reads a
/// clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HysteresisDetector {
    low: i64,
    high: i64,
    state: HysteresisState,
    rising: u64,
    falling: u64,
}

impl HysteresisDetector {
    /// Creates a detector.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidThresholds`] unless `low < high`.
    pub const fn new(low: i64, high: i64) -> Result<Self, Error> {
        if low >= high {
            return Err(Error::InvalidThresholds);
        }
        Ok(Self {
            low,
            high,
            state: HysteresisState::Unknown,
            rising: 0,
            falling: 0,
        })
    }

    /// Processes one sample observed at caller time/index `at`.
    pub fn push<S: Sample>(&mut self, sample: S, at: u64) -> Option<CrossingEvent> {
        let value = sample.to_i64();
        match self.state {
            HysteresisState::Unknown => {
                if value >= self.high {
                    self.state = HysteresisState::High;
                } else if value <= self.low {
                    self.state = HysteresisState::Low;
                }
                None
            }
            HysteresisState::Low if value >= self.high => {
                self.state = HysteresisState::High;
                self.rising = self.rising.saturating_add(1);
                Some(CrossingEvent {
                    edge: Edge::Rising,
                    at,
                    value,
                })
            }
            HysteresisState::High if value <= self.low => {
                self.state = HysteresisState::Low;
                self.falling = self.falling.saturating_add(1);
                Some(CrossingEvent {
                    edge: Edge::Falling,
                    at,
                    value,
                })
            }
            HysteresisState::Low | HysteresisState::High => None,
        }
    }

    /// Current state.
    #[must_use]
    pub const fn state(&self) -> HysteresisState {
        self.state
    }

    /// Rising events emitted so far (saturating).
    #[must_use]
    pub const fn rising_count(&self) -> u64 {
        self.rising
    }

    /// Falling events emitted so far (saturating).
    #[must_use]
    pub const fn falling_count(&self) -> u64 {
        self.falling
    }

    /// Returns to `Unknown` and clears the counters (thresholds kept).
    pub fn reset(&mut self) {
        self.state = HysteresisState::Unknown;
        self.rising = 0;
        self.falling = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_crossings_ignore_on_level_samples() {
        let mut z = LevelCrossings::zero();
        // Sides: +, -, (0), -, +, (0), (0), +, -  -> 3 crossings.
        z.push_slice(&[1i16, -1, 0, -2, 3, 0, 0, 4, -5]);
        assert_eq!(z.count(), 3);
        z.reset();
        assert_eq!(z.count(), 0);
        assert!(!z.push(-1i8));
        assert!(z.push(1i8));
    }

    #[test]
    fn touching_level_is_not_a_crossing() {
        let mut z = LevelCrossings::zero();
        z.push_slice(&[1i32, 0, 1, 0, 1]);
        assert_eq!(z.count(), 0);
    }

    #[test]
    fn level_crossings_with_offset() {
        // ADC around mid-scale 2048.
        let mut c = LevelCrossings::new(2048);
        c.push_slice(&[2000u16, 2100, 2048, 2200, 1900]);
        assert_eq!(c.count(), 2);
        assert_eq!(c.level(), 2048);
    }

    #[test]
    fn hysteresis_rejects_bad_thresholds() {
        assert_eq!(HysteresisDetector::new(5, 5), Err(Error::InvalidThresholds));
        assert_eq!(HysteresisDetector::new(6, 5), Err(Error::InvalidThresholds));
    }

    #[test]
    fn hysteresis_sequence() {
        let mut h = HysteresisDetector::new(10, 20).unwrap();
        let samples = [5i32, 15, 21, 15, 11, 9, 19, 25];
        let mut events = [None; 8];
        for (i, (&s, e)) in samples.iter().zip(events.iter_mut()).enumerate() {
            *e = h.push(s, i as u64);
        }
        assert_eq!(events[0], None); // Unknown -> Low, no event
        assert_eq!(events[2], Some(CrossingEvent { edge: Edge::Rising, at: 2, value: 21 }));
        assert_eq!(events[5], Some(CrossingEvent { edge: Edge::Falling, at: 5, value: 9 }));
        assert_eq!(events[7], Some(CrossingEvent { edge: Edge::Rising, at: 7, value: 25 }));
        assert_eq!(events.iter().filter(|e| e.is_some()).count(), 3);
        assert_eq!(h.rising_count(), 2);
        assert_eq!(h.falling_count(), 1);
        assert_eq!(h.state(), HysteresisState::High);
    }

    #[test]
    fn hysteresis_suppresses_chatter() {
        let mut h = HysteresisDetector::new(-70, -60).unwrap();
        // RSSI-like noise around the high threshold after starting low.
        let mut n = 0;
        for (i, s) in [-80i8, -59, -61, -59, -61, -60, -62].iter().enumerate() {
            if h.push(*s, i as u64).is_some() {
                n += 1;
            }
        }
        assert_eq!(n, 1);
        h.reset();
        assert_eq!(h.state(), HysteresisState::Unknown);
    }

    #[test]
    fn hysteresis_unknown_start_high() {
        let mut h = HysteresisDetector::new(0, 10).unwrap();
        assert_eq!(h.push(50u8, 0), None);
        assert_eq!(h.state(), HysteresisState::High);
        assert_eq!(h.push(5u8, 1), None);
        assert_eq!(h.push(0u8, 2).map(|e| e.edge), Some(Edge::Falling));
    }
}
