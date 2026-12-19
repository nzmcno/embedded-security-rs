//! Frame segmentation by long spaces.

use crate::pulse::{Level, PulseTrain};

/// A frame: pulse indices `[start, end)` of the original train, plus the gap that ended it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Frame {
    /// Index of the first pulse (always a mark).
    pub start: usize,
    /// Index one past the last pulse of the frame (the gap is not included).
    pub end: usize,
    /// Duration of the space that ended the frame; `None` if the train ended first.
    pub gap_after_us: Option<u32>,
}

impl Frame {
    /// Number of pulses in the frame.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// `true` if the frame holds no pulses (never produced by [`Frames`]).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Iterator over the frames of a train; see [`frames`].
#[derive(Debug, Clone)]
pub struct Frames<'a> {
    train: PulseTrain<'a>,
    pos: usize,
    gap_us: u32,
}

/// Splits `train` into frames separated by spaces of at least `gap_us` (a `gap_us` of 0 is
/// treated as 1). Leading spaces before the first mark are skipped; each frame starts with a
/// mark. Raw pulses are inspected (no glitch filtering), so a glitch mark inside a long gap
/// yields its own short frame, which protocol decoders then reject.
///
/// Typical gap: 10 ms. SB-Projects documents that a SIRC receiver must wait at least 10 ms
/// after the last bit; NEC leader spaces (4.5 ms) and RC-5 double half-bits (~1.8 ms) stay
/// below it.
#[must_use]
pub fn frames(train: PulseTrain<'_>, gap_us: u32) -> Frames<'_> {
    Frames {
        train,
        pos: 0,
        gap_us: gap_us.max(1),
    }
}

impl Iterator for Frames<'_> {
    type Item = Frame;

    fn next(&mut self) -> Option<Frame> {
        // Skip to the next mark. Bounded by the train length.
        loop {
            let p = self.train.get(self.pos)?;
            if p.level == Level::Mark {
                break;
            }
            self.pos += 1;
        }
        let start = self.pos;
        loop {
            match self.train.get(self.pos) {
                None => {
                    return Some(Frame {
                        start,
                        end: self.pos,
                        gap_after_us: None,
                    })
                }
                Some(p) if p.level == Level::Space && p.duration_us >= self.gap_us => {
                    let end = self.pos;
                    self.pos += 1;
                    return Some(Frame {
                        start,
                        end,
                        gap_after_us: Some(p.duration_us),
                    });
                }
                Some(_) => self.pos += 1,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pulse::Pulse;
    use std::vec::Vec;

    #[test]
    fn splits_on_long_spaces_and_skips_leading_spaces() {
        let p = [
            Pulse::space(50_000),
            Pulse::mark(500),
            Pulse::space(500),
            Pulse::mark(500),
            Pulse::space(20_000),
            Pulse::mark(700),
            Pulse::space(30_000),
            Pulse::space(1_000),
        ];
        let t = PulseTrain::from_pulses(&p);
        let f: Vec<Frame> = frames(t, 10_000).collect();
        assert_eq!(
            f,
            [
                Frame { start: 1, end: 4, gap_after_us: Some(20_000) },
                Frame { start: 5, end: 6, gap_after_us: Some(30_000) },
            ]
        );
        assert_eq!(t.frame(&f[0]).map(|s| s.len()), Some(3));
    }

    #[test]
    fn unterminated_last_frame() {
        let d = [500, 500, 500];
        let f: Vec<Frame> = frames(PulseTrain::alternating(&d, Level::Mark), 10_000).collect();
        assert_eq!(f, [Frame { start: 0, end: 3, gap_after_us: None }]);
    }

    #[test]
    fn empty_and_space_only() {
        assert_eq!(frames(PulseTrain::alternating(&[], Level::Mark), 1).count(), 0);
        let d = [1, 2, 3];
        let t = PulseTrain::from_pulses(&[]);
        assert_eq!(frames(t, 1).count(), 0);
        let s = [Pulse::space(1), Pulse::space(2)];
        assert_eq!(frames(PulseTrain::from_pulses(&s), 1).count(), 0);
        // Zero gap treated as 1: every space ends a frame.
        let f: Vec<Frame> = frames(PulseTrain::alternating(&d, Level::Mark), 0).collect();
        assert_eq!(f.len(), 2);
    }
}
