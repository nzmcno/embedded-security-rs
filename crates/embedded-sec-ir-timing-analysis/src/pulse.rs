//! Pulse values, zero-copy input views and the glitch filter.

use core::iter::Peekable;

use crate::frames::Frame;

/// Level of a demodulated IR signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Level {
    /// Carrier burst present ("mark", "pulse"). Active-low receiver output must be inverted by
    /// the adapter so that a burst is a `Mark`.
    Mark,
    /// No carrier ("space", "pause").
    Space,
}

impl Level {
    /// The other level.
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Mark => Self::Space,
            Self::Space => Self::Mark,
        }
    }
}

/// One demodulated pulse: a level held for `duration_us` microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Pulse {
    /// Signal level.
    pub level: Level,
    /// Duration in microseconds.
    pub duration_us: u32,
}

impl Pulse {
    /// A mark of `duration_us`.
    #[must_use]
    pub const fn mark(duration_us: u32) -> Self {
        Self {
            level: Level::Mark,
            duration_us,
        }
    }

    /// A space of `duration_us`.
    #[must_use]
    pub const fn space(duration_us: u32) -> Self {
        Self {
            level: Level::Space,
            duration_us,
        }
    }
}

/// `true` if a pulse of `duration_us` counts as a glitch for `threshold_us`.
///
/// Zero-length pulses are always glitches; otherwise pulses strictly shorter than the
/// threshold are glitches.
pub(crate) const fn is_glitch(duration_us: u32, threshold_us: u32) -> bool {
    duration_us == 0 || duration_us < threshold_us
}

/// A borrowed, zero-copy view of a pulse train in one of two common capture layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PulseTrain<'a> {
    /// Explicit `(level, duration)` pulses. Adjacent pulses may repeat a level; analysis
    /// functions report or merge that.
    Pulses(&'a [Pulse]),
    /// Alternating durations starting with `first`; element `i` has level `first` for even
    /// `i` and the opposite level for odd `i`.
    Alternating {
        /// Durations in microseconds.
        durations: &'a [u32],
        /// Level of `durations[0]`.
        first: Level,
    },
}

impl<'a> PulseTrain<'a> {
    /// View over explicit pulses.
    #[must_use]
    pub const fn from_pulses(pulses: &'a [Pulse]) -> Self {
        Self::Pulses(pulses)
    }

    /// View over alternating durations starting with `first`.
    #[must_use]
    pub const fn alternating(durations: &'a [u32], first: Level) -> Self {
        Self::Alternating { durations, first }
    }

    /// Number of pulses.
    #[must_use]
    pub const fn len(&self) -> usize {
        match self {
            Self::Pulses(p) => p.len(),
            Self::Alternating { durations, .. } => durations.len(),
        }
    }

    /// `true` if the train holds no pulses.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Pulse at `index`, or `None` past the end.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<Pulse> {
        match *self {
            Self::Pulses(p) => p.get(index).copied(),
            Self::Alternating { durations, first } => {
                durations.get(index).map(|&duration_us| Pulse {
                    level: if index % 2 == 0 {
                        first
                    } else {
                        first.opposite()
                    },
                    duration_us,
                })
            }
        }
    }

    /// Sub-train `[start, end)`, or `None` if the range is out of bounds or reversed.
    #[must_use]
    pub fn slice(&self, start: usize, end: usize) -> Option<PulseTrain<'a>> {
        match *self {
            Self::Pulses(p) => p.get(start..end).map(PulseTrain::Pulses),
            Self::Alternating { durations, first } => {
                durations
                    .get(start..end)
                    .map(|durations| PulseTrain::Alternating {
                        durations,
                        first: if start % 2 == 0 {
                            first
                        } else {
                            first.opposite()
                        },
                    })
            }
        }
    }

    /// Sub-train covered by `frame` (see [`crate::frames`]).
    #[must_use]
    pub fn frame(&self, frame: &Frame) -> Option<PulseTrain<'a>> {
        self.slice(frame.start, frame.end)
    }

    /// Iterator over the pulses.
    #[must_use]
    pub const fn iter(&self) -> PulseIter<'a> {
        PulseIter {
            train: *self,
            index: 0,
        }
    }
}

impl<'a> IntoIterator for PulseTrain<'a> {
    type Item = Pulse;
    type IntoIter = PulseIter<'a>;

    fn into_iter(self) -> PulseIter<'a> {
        self.iter()
    }
}

/// Iterator over a [`PulseTrain`].
#[derive(Debug, Clone)]
pub struct PulseIter<'a> {
    train: PulseTrain<'a>,
    index: usize,
}

impl Iterator for PulseIter<'_> {
    type Item = Pulse;

    fn next(&mut self) -> Option<Pulse> {
        let pulse = self.train.get(self.index)?;
        // `index < len <= isize::MAX`, cannot overflow.
        self.index += 1;
        Some(pulse)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.train.len().saturating_sub(self.index);
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for PulseIter<'_> {}

/// Iterator adapter that removes glitches and merges adjacent same-level pulses.
///
/// - A pulse is a glitch if it is zero-length or shorter than `threshold_us`.
/// - Leading glitches are dropped.
/// - A glitch after a valid pulse is absorbed into that pulse (its duration is added), and a
///   following pulse of the same level as that valid pulse is merged into it too. Example:
///   `Mark 560, Space 20, Mark 540` with threshold 100 becomes `Mark 1120`.
/// - Adjacent pulses of equal level are merged even when neither is a glitch.
///
/// With `threshold_us == 0` only zero-length pulses are glitches. Durations saturate at
/// `u32::MAX`. Work is linear in the input length.
#[derive(Debug, Clone)]
pub struct Deglitch<I: Iterator<Item = Pulse>> {
    inner: Peekable<I>,
    threshold_us: u32,
    removed: u32,
}

impl<I: Iterator<Item = Pulse>> Deglitch<I> {
    /// Wraps `pulses`, treating pulses shorter than `threshold_us` as glitches.
    pub fn new<T: IntoIterator<IntoIter = I>>(pulses: T, threshold_us: u32) -> Self {
        Self {
            inner: pulses.into_iter().peekable(),
            threshold_us,
            removed: 0,
        }
    }

    /// Number of glitch pulses removed so far (saturating).
    #[must_use]
    pub const fn removed(&self) -> u32 {
        self.removed
    }
}

impl<I: Iterator<Item = Pulse>> Iterator for Deglitch<I> {
    type Item = Pulse;

    fn next(&mut self) -> Option<Pulse> {
        let mut current = loop {
            let p = self.inner.next()?;
            if is_glitch(p.duration_us, self.threshold_us) {
                self.removed = self.removed.saturating_add(1);
            } else {
                break p;
            }
        };
        while let Some(&next) = self.inner.peek() {
            if is_glitch(next.duration_us, self.threshold_us) {
                self.removed = self.removed.saturating_add(1);
            } else if next.level != current.level {
                break;
            }
            current.duration_us = current.duration_us.saturating_add(next.duration_us);
            self.inner.next();
        }
        Some(current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn alternating_levels_and_slice() {
        let d = [10, 20, 30, 40];
        let t = PulseTrain::alternating(&d, Level::Mark);
        assert_eq!(t.len(), 4);
        assert_eq!(t.get(0), Some(Pulse::mark(10)));
        assert_eq!(t.get(1), Some(Pulse::space(20)));
        assert_eq!(t.get(4), None);
        let s = t.slice(1, 3).unwrap();
        assert_eq!(s.get(0), Some(Pulse::space(20)));
        assert_eq!(s.get(1), Some(Pulse::mark(30)));
        assert!(t.slice(3, 1).is_none());
        assert!(t.slice(0, 5).is_none());
        assert_eq!(t.slice(4, 4).map(|s| s.len()), Some(0));
    }

    #[test]
    fn iter_matches_get() {
        let p = [Pulse::mark(1), Pulse::mark(2), Pulse::space(3)];
        let t = PulseTrain::from_pulses(&p);
        let v: Vec<Pulse> = t.iter().collect();
        assert_eq!(v.as_slice(), &p);
        assert_eq!(t.iter().len(), 3);
    }

    #[test]
    fn deglitch_merges_glitch_and_neighbour() {
        let p = [
            Pulse::space(5),
            Pulse::mark(560),
            Pulse::space(20),
            Pulse::mark(540),
            Pulse::space(560),
        ];
        let mut g = Deglitch::new(PulseTrain::from_pulses(&p), 100);
        // Leading 5 µs space dropped; 560 + 20 + 540 = 1120.
        assert_eq!(g.next(), Some(Pulse::mark(1120)));
        assert_eq!(g.next(), Some(Pulse::space(560)));
        assert_eq!(g.next(), None);
        assert_eq!(g.removed(), 2);
    }

    #[test]
    fn deglitch_zero_threshold_only_merges_levels_and_zero() {
        let p = [Pulse::mark(1), Pulse::mark(2), Pulse::space(0), Pulse::space(3)];
        let v: Vec<Pulse> = Deglitch::new(PulseTrain::from_pulses(&p), 0).collect();
        // Zero-length space absorbed into the mark (adds 0), then the 3 µs space stands.
        assert_eq!(v, [Pulse::mark(3), Pulse::space(3)]);
    }

    #[test]
    fn deglitch_saturates() {
        let p = [Pulse::mark(u32::MAX), Pulse::mark(u32::MAX)];
        let v: Vec<Pulse> = Deglitch::new(PulseTrain::from_pulses(&p), 0).collect();
        assert_eq!(v, [Pulse::mark(u32::MAX)]);
    }

    #[test]
    fn deglitch_all_glitches_is_empty() {
        let p = [Pulse::mark(1), Pulse::space(2)];
        let mut g = Deglitch::new(PulseTrain::from_pulses(&p), 100);
        assert_eq!(g.next(), None);
        assert_eq!(g.removed(), 2);
    }
}
