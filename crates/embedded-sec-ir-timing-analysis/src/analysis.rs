//! One-call summary of a capture.

use crate::cluster::{Clusters, UnitEstimate};
use crate::error::Error;
use crate::frames::frames;
use crate::pulse::{Deglitch, Level, PulseTrain};
use crate::stats::{statistics, TrainStats};
use crate::tolerance::Tolerance;

/// Analysis parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AnalysisConfig {
    /// Tolerance for clustering and protocol matching.
    pub tolerance: Tolerance,
    /// Pulses shorter than this are glitches (default 100 µs, well below the shortest nominal
    /// pulse of the supported protocols, 562.5 µs).
    pub glitch_threshold_us: u32,
    /// Spaces at least this long separate frames (default 10 ms; see [`crate::frames`]).
    pub frame_gap_us: u32,
}

impl AnalysisConfig {
    /// Default glitch threshold in µs.
    pub const DEFAULT_GLITCH_THRESHOLD_US: u32 = 100;
    /// Default frame gap in µs.
    pub const DEFAULT_FRAME_GAP_US: u32 = 10_000;

    /// Creates a configuration.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidGap`] if `frame_gap_us == 0` or `glitch_threshold_us >= frame_gap_us`.
    pub const fn new(
        tolerance: Tolerance,
        glitch_threshold_us: u32,
        frame_gap_us: u32,
    ) -> Result<Self, Error> {
        if frame_gap_us == 0 || glitch_threshold_us >= frame_gap_us {
            return Err(Error::InvalidGap);
        }
        Ok(Self {
            tolerance,
            glitch_threshold_us,
            frame_gap_us,
        })
    }
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            tolerance: Tolerance::DEFAULT,
            glitch_threshold_us: Self::DEFAULT_GLITCH_THRESHOLD_US,
            frame_gap_us: Self::DEFAULT_FRAME_GAP_US,
        }
    }
}

/// Summary of a whole capture, see [`analyze`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TrainAnalysis<const C: usize> {
    /// Raw statistics (no filtering).
    pub stats: TrainStats,
    /// Timing classes of in-frame pulses after glitch removal (frame gaps excluded).
    pub clusters: Clusters<C>,
    /// Base-unit estimate from `clusters`.
    pub unit: Option<UnitEstimate>,
    /// Number of frames (saturating).
    pub frames: u32,
}

/// Computes statistics, up to `C` timing classes, a base-unit estimate and the frame count.
///
/// Clustering runs on the [`Deglitch`]ed train and skips spaces of at least
/// `config.frame_gap_us` (inter-frame gaps would otherwise dominate the classes). Work is
/// O(pulses × C). Use [`crate::frames`] + [`crate::identify`] for per-frame protocol results.
#[must_use]
pub fn analyze<const C: usize>(train: PulseTrain<'_>, config: &AnalysisConfig) -> TrainAnalysis<C> {
    let stats = statistics(train.iter(), config.glitch_threshold_us);
    let mut clusters = Clusters::<C>::new(config.tolerance);
    let gap = config.frame_gap_us;
    for p in Deglitch::new(train.iter(), config.glitch_threshold_us) {
        if p.level == Level::Space && p.duration_us >= gap {
            continue;
        }
        clusters.add(p);
    }
    let unit = clusters.estimate_unit();
    let frame_count = frames(train, gap).fold(0u32, |n, _| n.saturating_add(1));
    TrainAnalysis {
        stats,
        clusters,
        unit,
        frames: frame_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation() {
        assert_eq!(
            AnalysisConfig::new(Tolerance::DEFAULT, 0, 0),
            Err(Error::InvalidGap)
        );
        assert_eq!(
            AnalysisConfig::new(Tolerance::DEFAULT, 500, 500),
            Err(Error::InvalidGap)
        );
        assert!(AnalysisConfig::new(Tolerance::DEFAULT, 0, 1).is_ok());
    }

    #[test]
    fn analyze_two_sirc_like_frames() {
        // Two identical frames: 2400 600 1200 600 600, separated by a 25 ms gap.
        let d = [2400, 600, 1200, 600, 600, 25_000, 2400, 600, 1200, 600, 600];
        let a: TrainAnalysis<8> = analyze(
            PulseTrain::alternating(&d, Level::Mark),
            &AnalysisConfig::default(),
        );
        assert_eq!(a.frames, 2);
        assert_eq!(a.stats.pulses, 11);
        // Classes: Mark 2400, Space 600, Mark 1200, Mark 600 (gap excluded).
        assert_eq!(a.clusters.len(), 4);
        assert_eq!(a.unit.map(|u| u.unit_us), Some(600));
    }

    #[test]
    fn analyze_empty() {
        let a: TrainAnalysis<4> = analyze(
            PulseTrain::from_pulses(&[]),
            &AnalysisConfig::default(),
        );
        assert_eq!(a.frames, 0);
        assert!(a.clusters.is_empty());
        assert_eq!(a.unit, None);
    }
}
