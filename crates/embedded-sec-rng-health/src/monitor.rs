use core::fmt;

use crate::config::Config;
use crate::error::Failure;

/// What a source without a failure may be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Readiness {
    /// The start-up phase is not finished. No sample seen so far may be used.
    StartingUp {
        /// Samples that still have to pass.
        remaining: u32,
    },
    /// The start-up phase passed and no test has failed since. All samples seen
    /// since the last start, including those of the start-up phase, passed.
    Operational,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    StartingUp { passed: u32 },
    Operational,
    Failed(Failure),
}

/// Runs both tests of SP 800-90B section 4.4 over a stream of raw samples.
///
/// Feed **every** sample of one noise source in order, before any conditioning.
/// If samples were lost, for example by a buffer overrun, call
/// [`restart`](Self::restart): the tests assume consecutive samples.
///
/// The first failure is latched. All methods report it until `restart`.
///
/// The type is neither `Clone` nor `Copy`, because a copy would not see later
/// failures.
///
/// # Secrets
///
/// The monitor keeps two samples: the latest one and the reference value of the
/// current window. A failure and `restart` overwrite them with ordinary writes.
/// Nothing is wiped on drop, and the compiler may remove ordinary writes to memory
/// that is not read again. `Debug` shows neither samples nor how often they
/// occurred.
pub struct HealthMonitor {
    config: Config,
    state: State,
    repetition: RepetitionCount,
    proportion: AdaptiveProportion,
    failures: u32,
}

impl HealthMonitor {
    /// A monitor at the beginning of its start-up phase.
    #[must_use]
    pub const fn new(config: Config) -> Self {
        Self {
            config,
            state: State::StartingUp { passed: 0 },
            repetition: RepetitionCount::NEW,
            proportion: AdaptiveProportion::NEW,
            failures: 0,
        }
    }

    /// Tests one sample.
    ///
    /// - `Ok(Operational)`: this sample may be used. The sample that completes the
    ///   start-up phase returns this too; from then on the samples withheld during
    ///   start-up may be used as well.
    /// - `Ok(StartingUp)`: withhold or discard the sample.
    ///
    /// # Errors
    ///
    /// The latched [`Failure`]. Discard this sample and every sample that has not
    /// been used yet. Samples passed on earlier may already have been poor: the
    /// tests need some evidence before they fail. If both tests fail on the same
    /// sample, [`Failure::RepetitionCount`] is reported.
    pub fn observe(&mut self, sample: u32) -> Result<Readiness, Failure> {
        if let State::Failed(failure) = self.state {
            return Err(failure);
        }
        if let Some(failure) = self.test(sample) {
            self.clear();
            self.state = State::Failed(failure);
            self.failures = self.failures.saturating_add(1);
            return Err(failure);
        }
        if let State::StartingUp { passed } = self.state {
            let passed = passed.saturating_add(1);
            self.state = if passed >= self.config.startup_samples() {
                State::Operational
            } else {
                State::StartingUp { passed }
            };
        }
        self.readiness()
    }

    /// Tests samples in order and stops at the first failure.
    ///
    /// Returns the result for the whole batch; an empty batch returns the current
    /// [`readiness`](Self::readiness). Does not return while an endless iterator
    /// yields samples that pass.
    ///
    /// Each sample is tested as soon as the iterator yields it. If the iterator
    /// panics or drops samples, the samples yielded before remain counted; call
    /// [`restart`](Self::restart) because the sequence has a gap.
    ///
    /// # Errors
    ///
    /// The latched [`Failure`]. Discard the whole batch.
    pub fn observe_all<I>(&mut self, samples: I) -> Result<Readiness, Failure>
    where
        I: IntoIterator<Item = u32>,
    {
        for sample in samples {
            self.observe(sample)?;
        }
        self.readiness()
    }

    /// The current state, without testing a sample.
    ///
    /// # Errors
    ///
    /// The latched [`Failure`].
    pub const fn readiness(&self) -> Result<Readiness, Failure> {
        match self.state {
            State::StartingUp { passed } => Ok(Readiness::StartingUp {
                remaining: self.config.startup_samples().saturating_sub(passed),
            }),
            State::Operational => Ok(Readiness::Operational),
            State::Failed(failure) => Err(failure),
        }
    }

    /// Whether the start-up phase passed and no failure is latched.
    ///
    /// `true` does not mean that the source has the assessed entropy. It means that
    /// the tests found no gross failure.
    #[must_use]
    pub const fn is_operational(&self) -> bool {
        matches!(self.state, State::Operational)
    }

    /// Clears a latched failure and all test state and begins a new start-up phase.
    ///
    /// Also serves as the on-demand test of SP 800-90B section 4.3, requirement 5:
    /// call it on a working source and withhold samples until the source is
    /// operational again.
    ///
    /// Restarting after every failure turns a persistent failure into an endless
    /// series of attempts. Limit it with [`failure_count`](Self::failure_count).
    pub fn restart(&mut self) {
        self.clear();
        self.state = State::StartingUp { passed: 0 };
    }

    /// Number of failures since construction. [`restart`](Self::restart) does not
    /// reset it. Saturates at `u32::MAX`.
    #[must_use]
    pub const fn failure_count(&self) -> u32 {
        self.failures
    }

    /// The configuration in use.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    fn test(&mut self, sample: u32) -> Option<Failure> {
        if sample > self.config.max_sample() {
            return Some(Failure::SampleOutOfRange);
        }
        if self
            .repetition
            .fails(sample, self.config.repetition_cutoff())
        {
            return Some(Failure::RepetitionCount);
        }
        if self.proportion.fails(
            sample,
            self.config.proportion_cutoff(),
            self.config.window(),
        ) {
            return Some(Failure::AdaptiveProportion);
        }
        None
    }

    fn clear(&mut self) {
        self.repetition = RepetitionCount::NEW;
        self.proportion = AdaptiveProportion::NEW;
    }
}

impl fmt::Debug for HealthMonitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HealthMonitor")
            .field("config", &self.config)
            .field("state", &self.state)
            .field("failures", &self.failures)
            .finish_non_exhaustive()
    }
}

/// SP 800-90B section 4.4.1.
struct RepetitionCount {
    last: u32,
    /// Occurrences of `last` in a row; 0 before the first sample.
    run: u32,
}

impl RepetitionCount {
    const NEW: Self = Self { last: 0, run: 0 };

    fn fails(&mut self, sample: u32, cutoff: u32) -> bool {
        if self.run != 0 && sample == self.last {
            self.run = self.run.saturating_add(1);
        } else {
            self.last = sample;
            self.run = 1;
        }
        self.run >= cutoff
    }
}

/// SP 800-90B section 4.4.2.
struct AdaptiveProportion {
    reference: u32,
    /// Occurrences of `reference` in this window, the first sample included.
    matches: u32,
    /// Samples seen in this window; 0 at the start of a window.
    seen: u32,
}

impl AdaptiveProportion {
    const NEW: Self = Self {
        reference: 0,
        matches: 0,
        seen: 0,
    };

    fn fails(&mut self, sample: u32, cutoff: u32, window: u32) -> bool {
        if self.seen == 0 {
            self.reference = sample;
            self.matches = 0;
        }
        if sample == self.reference {
            self.matches = self.matches.saturating_add(1);
        }
        self.seen = self.seen.saturating_add(1);
        if self.seen >= window {
            self.seen = 0;
        }
        self.matches >= cutoff
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feeds samples until one fails and returns its index.
    fn first_failure(samples: &[u32], mut fails: impl FnMut(u32) -> bool) -> Option<usize> {
        samples.iter().position(|&sample| fails(sample))
    }

    #[test]
    fn repetition_fails_at_the_cutoff() {
        let mut test = RepetitionCount::NEW;
        assert_eq!(first_failure(&[5, 5, 5], |s| test.fails(s, 4)), None);
        assert!(test.fails(5, 4));
    }

    #[test]
    fn repetition_restarts_with_a_new_value() {
        let mut test = RepetitionCount::NEW;
        let samples = [5, 5, 5, 6, 5, 5, 5, 6, 6, 6];
        assert_eq!(first_failure(&samples, |s| test.fails(s, 4)), None);
        assert!(test.fails(6, 4));
    }

    #[test]
    fn leading_zeros_are_counted_from_one() {
        // The initial `last` is 0, which must not count as a sample.
        let mut test = RepetitionCount::NEW;
        assert_eq!(first_failure(&[0, 0, 0], |s| test.fails(s, 3)), Some(2));
        let mut test = AdaptiveProportion::NEW;
        assert_eq!(first_failure(&[0, 1, 0, 0], |s| test.fails(s, 3, 8)), Some(3));
    }

    #[test]
    fn proportion_counts_the_reference_only() {
        let mut test = AdaptiveProportion::NEW;
        // Reference 7; the many 8s do not count.
        let samples = [7, 8, 8, 8, 7, 8, 8, 7];
        assert_eq!(first_failure(&samples, |s| test.fails(s, 3, 8)), Some(7));
    }

    #[test]
    fn proportion_starts_over_after_a_window() {
        let mut test = AdaptiveProportion::NEW;
        // Windows of four: [7 7 8 8] [7 7 8 8] have two matches each.
        let samples = [7, 7, 8, 8, 7, 7, 8, 8];
        assert_eq!(first_failure(&samples, |s| test.fails(s, 3, 4)), None);
        // [8 7 8 8]: the reference is now 8.
        assert_eq!(first_failure(&[8, 7, 8, 8], |s| test.fails(s, 3, 4)), Some(3));
    }
}
