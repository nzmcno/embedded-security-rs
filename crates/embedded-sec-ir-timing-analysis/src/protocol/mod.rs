//! Protocol decoders and identification.
//!
//! Only protocols with publicly documented timing are supported (NEC, RC-5, Sony SIRC; see
//! each module for the cited source). Everything else is reported as
//! [`Identification::Unknown`]; the crate never guesses outside this set.

pub mod nec;
pub mod rc5;
pub mod sirc;

use crate::analysis::AnalysisConfig;
use crate::error::DecodeError;
use crate::fit::{Confidence, TimingFit};
use crate::pulse::{Deglitch, PulseTrain};

/// Confidence cap when an integrity check fails (NEC command inverse).
const INTEGRITY_FAILED_CAP: u8 = 40;
/// Confidence cap for the three-pulse NEC repeat code (little evidence).
const SHORT_FRAME_CAP: u8 = 60;

/// Supported protocol families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Protocol {
    /// NEC (including extended-address frames and repeat codes).
    Nec,
    /// Philips RC-5 (including extended RC-5).
    Rc5,
    /// Sony SIRC (12, 15, 20 bit).
    Sirc,
}

/// A decoded message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Decoded {
    /// NEC data frame.
    Nec(nec::NecFrame),
    /// NEC repeat code.
    NecRepeat,
    /// RC-5 message.
    Rc5(rc5::Rc5Frame),
    /// SIRC message.
    Sirc(sirc::SircFrame),
}

impl Decoded {
    /// Protocol family of this message.
    #[must_use]
    pub const fn protocol(&self) -> Protocol {
        match self {
            Self::Nec(_) | Self::NecRepeat => Protocol::Nec,
            Self::Rc5(_) => Protocol::Rc5,
            Self::Sirc(_) => Protocol::Sirc,
        }
    }
}

/// A successful identification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Match {
    /// Decoded message.
    pub decoded: Decoded,
    /// Heuristic ranking score.
    pub confidence: Confidence,
    /// Timing fit of the decoded pulses.
    pub fit: TimingFit,
}

/// Why each decoder rejected the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Rejections {
    /// NEC decoder error.
    pub nec: DecodeError,
    /// RC-5 decoder error.
    pub rc5: DecodeError,
    /// SIRC decoder error.
    pub sirc: DecodeError,
}

/// Outcome of [`identify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Identification {
    /// The best-scoring decoder succeeded.
    Known(Match),
    /// No supported protocol matched.
    Unknown(Rejections),
}

impl Identification {
    /// The match, if any.
    #[must_use]
    pub const fn known(&self) -> Option<&Match> {
        match self {
            Self::Known(m) => Some(m),
            Self::Unknown(_) => None,
        }
    }
}

/// Tries every supported decoder on one frame and returns the highest-confidence match.
///
/// The frame is first passed through [`Deglitch`] with `config.glitch_threshold_us`, and
/// decoders use `config.tolerance`. On equal confidence the order NEC, SIRC, RC-5 decides.
/// Work: three linear passes over the frame.
#[must_use]
pub fn identify(frame: PulseTrain<'_>, config: &AnalysisConfig) -> Identification {
    let pulses = Deglitch::new(frame.iter(), config.glitch_threshold_us);
    let tolerance = config.tolerance;

    let nec = nec::decode(pulses.clone(), tolerance).map(|f| {
        let (decoded, cap) = match f.value {
            nec::NecMessage::Frame(nec_frame) => {
                let cap = if nec_frame.integrity_ok() {
                    100
                } else {
                    INTEGRITY_FAILED_CAP
                };
                (Decoded::Nec(nec_frame), cap)
            }
            nec::NecMessage::Repeat => (Decoded::NecRepeat, SHORT_FRAME_CAP),
        };
        Match {
            decoded,
            confidence: Confidence::from_fit(&f.fit, cap),
            fit: f.fit,
        }
    });
    let sirc = sirc::decode(pulses.clone(), tolerance).map(|f| Match {
        decoded: Decoded::Sirc(f.value),
        confidence: Confidence::from_fit(&f.fit, 100),
        fit: f.fit,
    });
    let rc5 = rc5::decode(pulses, tolerance).map(|f| Match {
        decoded: Decoded::Rc5(f.value),
        confidence: Confidence::from_fit(&f.fit, 100),
        fit: f.fit,
    });

    let mut best: Option<Match> = None;
    for candidate in [
        nec.as_ref().ok().copied(),
        sirc.as_ref().ok().copied(),
        rc5.as_ref().ok().copied(),
    ]
    .into_iter()
    .flatten()
    {
        best = match best {
            Some(b) if b.confidence >= candidate.confidence => Some(b),
            _ => Some(candidate),
        };
    }
    match best {
        Some(m) => Identification::Known(m),
        None => Identification::Unknown(Rejections {
            nec: error_of(&nec),
            rc5: error_of(&rc5),
            sirc: error_of(&sirc),
        }),
    }
}

/// The error of a failed result. Only called when every result failed; the `Ok` arm is
/// unreachable in practice and maps to `Empty` rather than panicking.
fn error_of<T>(r: &Result<T, DecodeError>) -> DecodeError {
    match r {
        Err(e) => *e,
        Ok(_) => DecodeError::Empty,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pulse::{Level, Pulse};

    #[test]
    fn unknown_lists_reasons() {
        let d = [3000, 3000, 3000];
        let id = identify(PulseTrain::alternating(&d, Level::Mark), &AnalysisConfig::default());
        match id {
            Identification::Unknown(r) => {
                assert_eq!(r.nec, DecodeError::LeaderMismatch);
                assert_eq!(r.sirc, DecodeError::LeaderMismatch);
                assert_eq!(r.rc5, DecodeError::TimingMismatch { index: 0 });
            }
            Identification::Known(_) => panic!("unexpected match"),
        }
        assert!(id.known().is_none());
    }

    #[test]
    fn repeat_code_capped() {
        let p = [Pulse::mark(9000), Pulse::space(2250), Pulse::mark(563)];
        let id = identify(PulseTrain::from_pulses(&p), &AnalysisConfig::default());
        let m = id.known().copied().unwrap();
        assert_eq!(m.decoded, Decoded::NecRepeat);
        assert_eq!(m.decoded.protocol(), Protocol::Nec);
        assert_eq!(m.confidence.value(), SHORT_FRAME_CAP);
    }

    #[test]
    fn empty_frame_is_unknown() {
        let id = identify(PulseTrain::from_pulses(&[]), &AnalysisConfig::default());
        assert_eq!(
            id,
            Identification::Unknown(Rejections {
                nec: DecodeError::Empty,
                rc5: DecodeError::Empty,
                sirc: DecodeError::Empty,
            })
        );
    }
}
