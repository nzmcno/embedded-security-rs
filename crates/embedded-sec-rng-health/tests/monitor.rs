//! Behaviour of the monitor with hand-derived sample sequences.

use embedded_sec_rng_health::{
    Config, Error, Failure, FalseAlarmRate, HealthMonitor, MinEntropy, Readiness,
};

fn config(sample_bits: u32, millibits: u32, exponent: u32) -> Config {
    Config::new(
        sample_bits,
        MinEntropy::from_millibits(millibits).unwrap(),
        FalseAlarmRate::from_exponent(exponent).unwrap(),
    )
    .unwrap()
}

/// 8-bit samples, H = 8, alpha = 2^-20: repetition cutoff 1 + ceil(20/8) = 4,
/// proportion cutoff 13 (SP 800-90B Table 2), window 512.
fn bytes() -> HealthMonitor {
    let config = config(8, 8000, 20);
    assert_eq!(config.repetition_cutoff(), 4);
    assert_eq!(config.proportion_cutoff(), 13);
    assert_eq!(config.window(), 512);
    HealthMonitor::new(config)
}

/// Binary samples, H = 1, alpha = 2^-20: repetition cutoff 1 + 20 = 21,
/// proportion cutoff 589 (SP 800-90B Table 2), window 1024.
fn bits() -> HealthMonitor {
    let config = config(1, 1000, 20);
    assert_eq!(config.repetition_cutoff(), 21);
    assert_eq!(config.proportion_cutoff(), 589);
    assert_eq!(config.window(), 1024);
    HealthMonitor::new(config)
}

/// Not random, but unremarkable to both tests: no value repeats in a row, and
/// each occurs twice in a window of 512.
fn counter(len: u32) -> impl Iterator<Item = u32> {
    (0..len).map(|i| i % 256)
}

/// One window of 512 samples that holds `value` at `positions` and values from
/// 1 to 200 elsewhere, none of them twice in a row.
fn window_with(value: u32, positions: &[u32]) -> Vec<u32> {
    (0..512)
        .map(|i| if positions.contains(&i) { value } else { 1 + i % 200 })
        .collect()
}

/// Index and kind of the first failure.
fn first_failure(monitor: &mut HealthMonitor, samples: &[u32]) -> Option<(usize, Failure)> {
    samples
        .iter()
        .enumerate()
        .find_map(|(index, &sample)| monitor.observe(sample).err().map(|failure| (index, failure)))
}

#[test]
fn new_monitor_is_not_operational() {
    let monitor = bytes();
    assert!(!monitor.is_operational());
    assert_eq!(monitor.readiness(), Ok(Readiness::StartingUp { remaining: 1024 }));
    assert_eq!(monitor.failure_count(), 0);
}

#[test]
fn startup_needs_1024_samples() {
    let mut monitor = bytes();
    for (index, sample) in (1..=1023u32).zip(counter(1023)) {
        assert_eq!(
            monitor.observe(sample),
            Ok(Readiness::StartingUp { remaining: 1024 - index })
        );
        assert!(!monitor.is_operational());
    }
    assert_eq!(monitor.observe(255), Ok(Readiness::Operational));
    assert!(monitor.is_operational());
    assert_eq!(monitor.observe(0), Ok(Readiness::Operational));
}

#[test]
fn startup_can_be_longer() {
    let config = config(8, 8000, 20).with_startup_samples(1500).unwrap();
    let mut monitor = HealthMonitor::new(config);
    assert_eq!(
        monitor.observe_all(counter(1499)),
        Ok(Readiness::StartingUp { remaining: 1 })
    );
    assert_eq!(monitor.observe(200), Ok(Readiness::Operational));
}

#[test]
fn failure_on_the_last_startup_sample() {
    // Samples 1021 to 1023 are equal; so is sample 1024, the fourth in a row.
    let mut monitor = bytes();
    assert!(monitor.observe_all(counter(1020)).is_ok());
    assert_eq!(
        monitor.observe_all([9, 9, 9]),
        Ok(Readiness::StartingUp { remaining: 1 })
    );
    assert_eq!(monitor.observe(9), Err(Failure::RepetitionCount));
    assert!(!monitor.is_operational());
}

#[test]
fn runs_continue_across_the_end_of_startup() {
    let mut monitor = bytes();
    assert!(monitor.observe_all(counter(1022)).is_ok());
    assert_eq!(monitor.observe_all([9, 9]), Ok(Readiness::Operational));
    assert_eq!(monitor.observe(9), Ok(Readiness::Operational));
    assert_eq!(monitor.observe(9), Err(Failure::RepetitionCount));
}

#[test]
fn empty_batch_returns_the_state() {
    let mut monitor = bytes();
    assert_eq!(
        monitor.observe_all([]),
        Ok(Readiness::StartingUp { remaining: 1024 })
    );
    assert!(monitor.observe_all([9; 4]).is_err());
    assert_eq!(monitor.observe_all([]), Err(Failure::RepetitionCount));
}

#[test]
fn repetition_boundary() {
    let mut monitor = bytes();
    // Three equal samples pass, any number of times.
    let samples = [7, 7, 7, 9, 7, 7, 7, 9, 9, 9];
    assert_eq!(first_failure(&mut monitor, &samples), None);
    assert_eq!(monitor.observe(9), Err(Failure::RepetitionCount));
}

#[test]
fn stuck_sources_fail_at_the_repetition_cutoff() {
    for value in [0, 1, 255] {
        assert_eq!(
            first_failure(&mut bytes(), &[value; 100]),
            Some((3, Failure::RepetitionCount)),
            "{value}"
        );
    }
    for value in [0, 1] {
        assert_eq!(
            first_failure(&mut bits(), &[value; 100]),
            Some((20, Failure::RepetitionCount)),
            "{value}"
        );
    }
}

#[test]
fn proportion_boundary() {
    // Twelve occurrences pass, the thirteenth fails.
    let mut positions: Vec<u32> = (0..12).map(|i| i * 10).collect();
    let mut monitor = bytes();
    assert_eq!(first_failure(&mut monitor, &window_with(0, &positions)), None);

    positions.push(300);
    assert_eq!(
        first_failure(&mut bytes(), &window_with(0, &positions)),
        Some((300, Failure::AdaptiveProportion))
    );
}

#[test]
fn the_strict_cutoff_allows_one_more_occurrence() {
    // 14 instead of 13, see `strict_cutoffs_by_hand` in src/cutoff.rs.
    let strict = config(8, 8000, 20).with_strict_proportion_cutoff().unwrap();
    assert_eq!(strict.proportion_cutoff(), 14);
    let mut positions: Vec<u32> = (0..13).map(|i| i * 10).collect();
    let mut monitor = HealthMonitor::new(strict);
    assert_eq!(first_failure(&mut monitor, &window_with(0, &positions)), None);

    positions.push(300);
    assert_eq!(
        first_failure(&mut HealthMonitor::new(strict), &window_with(0, &positions)),
        Some((300, Failure::AdaptiveProportion))
    );

    // 512 * 0.043 bits meet alpha = 2^-22, 511 * 0.043 bits do not.
    assert_eq!(
        config(8, 43, 22).with_strict_proportion_cutoff(),
        Err(Error::EntropyTooLow)
    );
}

#[test]
fn window_boundary() {
    // Twelve occurrences, the reference included.
    let mut positions: Vec<u32> = (0..12).map(|i| i * 10).collect();
    let twelve = window_with(0, &positions);

    // Position 511 is the last one of the window and still counts.
    positions.push(511);
    assert_eq!(
        first_failure(&mut bytes(), &window_with(0, &positions)),
        Some((511, Failure::AdaptiveProportion))
    );

    // Position 512 starts a new window. Two windows with twelve occurrences pass.
    let mut monitor = bytes();
    assert_eq!(first_failure(&mut monitor, &twelve), None);
    assert_eq!(first_failure(&mut monitor, &twelve), None);
    assert_eq!(monitor.readiness(), Ok(Readiness::Operational));
}

#[test]
fn only_the_first_value_of_a_window_is_counted() {
    // The value 0 occurs 256 times but is not the reference: positions 1, 3, 5, ..
    let positions: Vec<u32> = (0..256).map(|i| 2 * i + 1).collect();
    let samples = window_with(0, &positions);
    let mut monitor = bytes();
    assert_eq!(first_failure(&mut monitor, &samples), None);
    // In a window that starts with 0 it fails at its thirteenth occurrence. Shifting
    // the pattern by one sample puts occurrences at positions 0, 2, .., 24.
    assert_eq!(
        first_failure(&mut monitor, &samples[1..]),
        Some((24, Failure::AdaptiveProportion))
    );
}

#[test]
fn moderate_bias_is_detected() {
    // 0 at every 16th position: the 13th occurrence is at 12 * 16 = 192.
    let often: Vec<u32> = (0..512).step_by(16).collect();
    assert_eq!(
        first_failure(&mut bytes(), &window_with(0, &often)),
        Some((192, Failure::AdaptiveProportion))
    );
    // 0 at every 64th position: eight occurrences.
    let seldom: Vec<u32> = (0..512).step_by(64).collect();
    assert_eq!(first_failure(&mut bytes(), &window_with(0, &seldom)), None);
}

#[test]
fn biased_bits_are_detected() {
    // Repeating 1 1 0: two thirds ones, never more than two in a row. After 3k
    // samples there are 2k ones. The 589th one is the first of its group:
    // 588 ones in 294 groups, so it is at index 3 * 294 = 882.
    let samples: Vec<u32> = (0..1024).map(|i| u32::from(i % 3 != 2)).collect();
    assert_eq!(
        first_failure(&mut bits(), &samples),
        Some((882, Failure::AdaptiveProportion))
    );
}

#[test]
fn alternating_patterns() {
    // Alternating bytes: the reference is at 0, 2, .., so its 13th is at 24.
    let bytes_pattern: Vec<u32> = (0..100).map(|i| if i % 2 == 0 { 0x55 } else { 0xAA }).collect();
    assert_eq!(
        first_failure(&mut bytes(), &bytes_pattern),
        Some((24, Failure::AdaptiveProportion))
    );
    // Alternating bits have no entropy, but 512 equal bits in 1024 are normal.
    // Neither test detects them. SP 800-90B section 4.3, requirement 8 names this
    // failure mode as one that needs a test of its own.
    let bits_pattern: Vec<u32> = (0..4096).map(|i| i % 2).collect();
    let mut monitor = bits();
    assert_eq!(first_failure(&mut monitor, &bits_pattern), None);
    assert!(monitor.is_operational());
}

#[test]
fn repetition_is_reported_when_both_tests_fail() {
    // H = 16, alpha = 2^-20: both cutoffs are 3 (1 + ceil(20/16); see src/cutoff.rs).
    let config = config(16, 16_000, 20);
    assert_eq!((config.repetition_cutoff(), config.proportion_cutoff()), (3, 3));
    assert_eq!(
        first_failure(&mut HealthMonitor::new(config), &[5, 5, 5]),
        Some((2, Failure::RepetitionCount))
    );
    assert_eq!(
        first_failure(&mut HealthMonitor::new(config), &[5, 5, 6, 5]),
        Some((3, Failure::AdaptiveProportion))
    );
}

#[test]
fn failure_is_latched_until_restart() {
    let mut monitor = bytes();
    assert!(monitor.observe_all(counter(2000)).is_ok());
    assert!(monitor.is_operational());
    // counter(2000) ends with 1999 % 256 = 207.
    assert_eq!(monitor.observe_all([9; 4]), Err(Failure::RepetitionCount));

    for sample in counter(3000).chain([1000]) {
        assert_eq!(monitor.observe(sample), Err(Failure::RepetitionCount));
    }
    assert_eq!(monitor.readiness(), Err(Failure::RepetitionCount));
    assert!(!monitor.is_operational());
    assert_eq!(monitor.failure_count(), 1);

    monitor.restart();
    assert!(!monitor.is_operational());
    assert_eq!(monitor.readiness(), Ok(Readiness::StartingUp { remaining: 1024 }));
    assert_eq!(monitor.failure_count(), 1);
    assert_eq!(monitor.observe_all(counter(1024)), Ok(Readiness::Operational));
}

#[test]
fn restart_discards_runs_windows_and_progress() {
    let mut monitor = bytes();
    assert!(monitor.observe_all(counter(1000)).is_ok());
    assert!(monitor.observe_all([9, 9, 9]).is_ok());
    monitor.restart();
    assert_eq!(
        monitor.observe_all([9, 9, 9]),
        Ok(Readiness::StartingUp { remaining: 1021 })
    );
    assert_eq!(monitor.failure_count(), 0);

    // Twelve occurrences, a restart, twelve more: no window holds thirteen.
    let positions: Vec<u32> = (0..12).map(|i| i * 10).collect();
    let samples = window_with(0, &positions);
    let mut monitor = bytes();
    assert_eq!(first_failure(&mut monitor, &samples[..200]), None);
    monitor.restart();
    assert_eq!(first_failure(&mut monitor, &samples[..200]), None);
}

#[test]
fn restart_of_an_operational_source_is_an_on_demand_test() {
    let mut monitor = bytes();
    assert_eq!(monitor.observe_all(counter(1024)), Ok(Readiness::Operational));
    monitor.restart();
    assert!(!monitor.is_operational());
    assert!(monitor.observe_all(counter(1023)).is_ok());
    assert!(!monitor.is_operational());
    assert_eq!(monitor.observe(255), Ok(Readiness::Operational));
}

#[test]
fn failures_are_counted() {
    let mut monitor = bytes();
    for count in 1..=3 {
        assert!(monitor.observe_all([9; 10]).is_err());
        assert_eq!(monitor.failure_count(), count);
        monitor.restart();
    }
}

#[test]
fn samples_that_do_not_fit_are_a_failure() {
    let mut monitor = bytes();
    assert!(monitor.observe(255).is_ok());
    assert_eq!(monitor.observe(256), Err(Failure::SampleOutOfRange));
    assert_eq!(monitor.observe(0), Err(Failure::SampleOutOfRange));

    // Packed bits given to a monitor for single bits.
    let mut monitor = bits();
    assert_eq!(monitor.observe_all([1, 0]), Ok(Readiness::StartingUp { remaining: 1022 }));
    assert_eq!(monitor.observe(0b1010_0101), Err(Failure::SampleOutOfRange));

    let mut monitor = HealthMonitor::new(config(32, 1000, 20));
    assert!(monitor.observe(u32::MAX).is_ok());
}

#[test]
fn debug_shows_no_samples() {
    let sample = 0xDEAD_BEEF;
    let mut monitor = HealthMonitor::new(config(32, 1000, 20));
    assert!(monitor.observe(sample).is_ok());
    for text in [format!("{monitor:?}"), format!("{monitor:x?}"), format!("{monitor:#?}")] {
        assert!(!text.contains(&sample.to_string()), "{text}");
        assert!(!text.to_lowercase().contains("deadbeef"), "{text}");
        assert!(text.contains("StartingUp"), "{text}");
    }
}

#[test]
fn configuration_works_in_constants() {
    const CONFIG: Config = {
        let Ok(min_entropy) = MinEntropy::from_millibits(8000) else {
            panic!("min-entropy")
        };
        let Ok(rate) = FalseAlarmRate::from_exponent(20) else {
            panic!("false alarm rate")
        };
        match Config::new(8, min_entropy, rate) {
            Ok(config) => config,
            Err(_) => panic!("configuration"),
        }
    };
    assert_eq!(CONFIG, config(8, 8000, 20));
}
