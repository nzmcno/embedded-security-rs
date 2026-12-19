//! Timing-fit bookkeeping shared by the protocol decoders.

use core::iter::Peekable;

use crate::error::DecodeError;
use crate::pulse::{Level, Pulse};
use crate::tolerance::{deviation_permille, Tolerance};

/// How closely the matched pulses followed the protocol's nominal durations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct TimingFit {
    /// Pulses compared against a nominal duration (trailing gaps are not compared).
    pub pulses_checked: u32,
    /// Mean relative deviation in permille.
    pub mean_deviation_permille: u32,
    /// Largest relative deviation in permille.
    pub max_deviation_permille: u32,
}

/// Heuristic match score from 0 to 100, used to rank candidate decodings.
///
/// `score = 100 - min(100, 2 × mean deviation in percent)`, then capped by protocol-specific
/// rules (failed integrity check, very short frames). It is **not** a probability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Confidence(u8);

impl Confidence {
    /// Score in `0..=100`.
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }

    /// Score from a timing fit, capped at `cap` (values above 100 are treated as 100).
    #[must_use]
    pub fn from_fit(fit: &TimingFit, cap: u8) -> Self {
        let mean_percent = fit.mean_deviation_permille / 10;
        let score = 100u32.saturating_sub(mean_percent.saturating_mul(2));
        let capped = score.min(u32::from(cap.min(100)));
        // `capped <= 100`, conversion cannot fail.
        Self(u8::try_from(capped).unwrap_or(100))
    }
}

/// A decoded value together with its timing fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Fitted<T> {
    /// Decoded value.
    pub value: T,
    /// Timing fit of the pulses that produced it.
    pub fit: TimingFit,
}

impl<T> Fitted<T> {
    pub(crate) const fn new(value: T, fit: TimingFit) -> Self {
        Self { value, fit }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct FitAccumulator {
    count: u32,
    sum: u64,
    max: u32,
}

impl FitAccumulator {
    fn record(&mut self, duration_us: u32, nominal_us: u32) {
        let dev = deviation_permille(duration_us, nominal_us);
        self.count = self.count.saturating_add(1);
        self.sum = self.sum.saturating_add(u64::from(dev));
        self.max = self.max.max(dev);
    }

    fn finish(&self) -> TimingFit {
        let mean = if self.count == 0 {
            0
        } else {
            u32::try_from(self.sum / u64::from(self.count)).unwrap_or(u32::MAX)
        };
        TimingFit {
            pulses_checked: self.count,
            mean_deviation_permille: mean,
            max_deviation_permille: self.max,
        }
    }
}

/// Sequential pulse reader used by the decoders. Skips leading spaces on construction.
pub(crate) struct Reader<I: Iterator<Item = Pulse>> {
    inner: Peekable<I>,
    index: u32,
    tolerance: Tolerance,
    acc: FitAccumulator,
}

impl<I: Iterator<Item = Pulse>> Reader<I> {
    pub(crate) fn new(pulses: I, tolerance: Tolerance) -> Self {
        let mut inner = pulses.peekable();
        let mut index: u32 = 0;
        while let Some(&p) = inner.peek() {
            if p.level != Level::Space {
                break;
            }
            inner.next();
            index = index.saturating_add(1);
        }
        Self {
            inner,
            index,
            tolerance,
            acc: FitAccumulator::default(),
        }
    }

    /// `true` if no pulse remains.
    pub(crate) fn is_empty(&mut self) -> bool {
        self.inner.peek().is_none()
    }

    /// Next pulse without consuming it.
    pub(crate) fn peek(&mut self) -> Option<Pulse> {
        self.inner.peek().copied()
    }

    /// Consumes the next pulse, returning its index.
    pub(crate) fn take(&mut self) -> Option<(u32, Pulse)> {
        let p = self.inner.next()?;
        let index = self.index;
        self.index = self.index.saturating_add(1);
        Some((index, p))
    }

    /// Consumes a pulse of `level` matching `nominal_us`.
    pub(crate) fn expect(&mut self, level: Level, nominal_us: u32) -> Result<(), DecodeError> {
        self.classify(level, &[nominal_us]).map(|_| ())
    }

    /// Consumes a pulse of `level` and returns the index into `candidates` of the nearest
    /// nominal duration within tolerance.
    pub(crate) fn classify(&mut self, level: Level, candidates: &[u32]) -> Result<usize, DecodeError> {
        let (index, p) = self.take().ok_or(DecodeError::Truncated)?;
        if p.level != level {
            return Err(DecodeError::UnexpectedLevel { index });
        }
        self.classify_pulse(index, p, candidates)
    }

    /// Classifies an already consumed pulse (level not checked).
    pub(crate) fn classify_pulse(
        &mut self,
        index: u32,
        p: Pulse,
        candidates: &[u32],
    ) -> Result<usize, DecodeError> {
        let mut best: Option<(usize, u32, u32)> = None; // (candidate, diff, nominal)
        for (i, &nominal) in candidates.iter().enumerate() {
            if !self.tolerance.matches(p.duration_us, nominal) {
                continue;
            }
            let diff = p.duration_us.abs_diff(nominal);
            match best {
                Some((_, d, _)) if d <= diff => {}
                _ => best = Some((i, diff, nominal)),
            }
        }
        let (i, _, nominal) = best.ok_or(DecodeError::TimingMismatch { index })?;
        self.acc.record(p.duration_us, nominal);
        Ok(i)
    }

    /// Accepts the end of input, optionally after one trailing space (the inter-frame gap,
    /// any duration, not compared). Any other remaining pulse is an error.
    pub(crate) fn finish(&mut self) -> Result<TimingFit, DecodeError> {
        if let Some(p) = self.peek() {
            if p.level == Level::Space {
                self.take();
            }
        }
        match self.take() {
            None => Ok(self.acc.finish()),
            Some((index, _)) => Err(DecodeError::TrailingPulses { index }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pulse::PulseTrain;

    #[test]
    fn confidence_formula() {
        let perfect = TimingFit::default();
        assert_eq!(Confidence::from_fit(&perfect, 100).value(), 100);
        assert_eq!(Confidence::from_fit(&perfect, 40).value(), 40);
        assert_eq!(Confidence::from_fit(&perfect, 255).value(), 100);
        let ten_percent = TimingFit {
            pulses_checked: 1,
            mean_deviation_permille: 100,
            max_deviation_permille: 100,
        };
        // 100 - 2 * 10 = 80.
        assert_eq!(Confidence::from_fit(&ten_percent, 100).value(), 80);
        let huge = TimingFit {
            pulses_checked: 1,
            mean_deviation_permille: u32::MAX,
            max_deviation_permille: u32::MAX,
        };
        assert_eq!(Confidence::from_fit(&huge, 100).value(), 0);
    }

    #[test]
    fn reader_skips_leading_spaces_and_tracks_index() {
        let d = [100, 200, 300];
        let mut r = Reader::new(PulseTrain::alternating(&d, Level::Space).iter(), Tolerance::DEFAULT);
        let (i, p) = r.take().unwrap();
        assert_eq!(i, 1);
        assert_eq!(p, Pulse::mark(200));
    }

    #[test]
    fn classify_picks_nearest_and_reports_mismatch() {
        let p = [Pulse::mark(900), Pulse::mark(5000)];
        let t = Tolerance::new(50, 0).unwrap();
        let mut r = Reader::new(PulseTrain::from_pulses(&p).iter(), t);
        // 900 matches both 600 (±300) and 1200 (±600). Both differences are 300; on a tie
        // the first candidate wins -> index 0. 5000 matches neither.
        assert_eq!(r.classify(Level::Mark, &[600, 1200]), Ok(0));
        assert_eq!(
            r.classify(Level::Mark, &[600, 1200]),
            Err(DecodeError::TimingMismatch { index: 1 })
        );
        assert_eq!(r.classify(Level::Mark, &[600]), Err(DecodeError::Truncated));
    }

    #[test]
    fn finish_allows_one_trailing_space_only() {
        let p = [Pulse::space(50_000)];
        let mut r = Reader::new(PulseTrain::from_pulses(&p).iter(), Tolerance::DEFAULT);
        // Leading space skipped; empty.
        assert!(r.finish().is_ok());

        let p = [Pulse::mark(1), Pulse::space(2), Pulse::mark(3)];
        let mut r = Reader::new(PulseTrain::from_pulses(&p).iter(), Tolerance::DEFAULT);
        r.take();
        assert_eq!(r.finish(), Err(DecodeError::TrailingPulses { index: 2 }));
    }
}
