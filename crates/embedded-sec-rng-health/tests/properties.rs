//! Property tests against references written independently of the library: the
//! monitor against the definition of the tests applied to the whole recorded
//! sequence, the cutoffs against a floating-point calculation.

use embedded_sec_rng_health::{
    Config, Error, Failure, FalseAlarmRate, HealthMonitor, MinEntropy, Readiness,
};
use proptest::prelude::*;
use proptest::sample::select;

fn config(sample_bits: u32, millibits: u32, exponent: u32) -> Result<Config, Error> {
    Config::new(
        sample_bits,
        MinEntropy::from_millibits(millibits)?,
        FalseAlarmRate::from_exponent(exponent)?,
    )
}

/// First failure of a recorded sequence, by definition: after each sample, look at
/// the last `C` samples and at the whole window that the sample belongs to.
fn reference(config: &Config, samples: &[u32]) -> Option<(usize, Failure)> {
    let repetition = config.repetition_cutoff() as usize;
    let proportion = config.proportion_cutoff() as usize;
    let window = config.window() as usize;
    for (index, &sample) in samples.iter().enumerate() {
        if u64::from(sample) >= 1 << config.sample_bits() {
            return Some((index, Failure::SampleOutOfRange));
        }
        let seen = &samples[..=index];
        if seen.len() >= repetition && seen[seen.len() - repetition..].iter().all(|&s| s == sample)
        {
            return Some((index, Failure::RepetitionCount));
        }
        let current = &seen[index / window * window..];
        if current.iter().filter(|&&s| s == current[0]).count() >= proportion {
            return Some((index, Failure::AdaptiveProportion));
        }
    }
    None
}

/// `P(X >= k)` for `X ~ Binomial(n, 2^-(millibits / 1000))`, from logarithms of
/// factorials.
fn binomial_tail(n: u32, millibits: u32, k: u32) -> f64 {
    let mut ln_factorial = vec![0.0f64];
    let mut sum = 0.0f64;
    for i in 1..=n {
        sum += f64::from(i).ln();
        ln_factorial.push(sum);
    }
    let ln_factorial = |m: u32| ln_factorial[m as usize];
    let ln_p = -f64::from(millibits) / 1000.0 * std::f64::consts::LN_2;
    let ln_q = (-ln_p.exp()).ln_1p();
    (k..=n)
        .map(|j| {
            let ln_choose = ln_factorial(n) - ln_factorial(j) - ln_factorial(n - j);
            (ln_choose + f64::from(j) * ln_p + f64::from(n - j) * ln_q).exp()
        })
        .sum()
}

/// Runs of samples from a small pool, so that both tests come close to their
/// cutoffs in many cases.
fn samples(max: u32) -> impl Strategy<Value = Vec<u32>> {
    prop::collection::vec((0..=max, 1usize..6), 0..700).prop_map(|runs| {
        runs.into_iter()
            .flat_map(|(value, len)| vec![value; len])
            .collect()
    })
}

/// A configuration and samples for it. The pool is `0..=max`.
fn case() -> impl Strategy<Value = (Config, Vec<u32>)> {
    select(vec![
        // Sample bits, millibits, false alarm exponent, largest value drawn.
        (1u32, 1000u32, 20u32, 1u32),
        (1, 500, 20, 1),
        (1, 300, 40, 1),
        // Non-binary sources whose samples come from a few values only.
        (8, 1000, 20, 1),
        (8, 1500, 20, 2),
        (8, 2000, 30, 3),
        (8, 4000, 20, 20),
        (8, 8000, 40, 40),
        // Includes samples that do not fit.
        (4, 1000, 20, 16),
    ])
    .prop_flat_map(|(bits, millibits, exponent, max)| {
        (Just(config(bits, millibits, exponent).unwrap()), samples(max))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn monitor_matches_the_definition((config, samples) in case()) {
        let expected = reference(&config, &samples);
        let mut monitor = HealthMonitor::new(config);
        for (index, &sample) in samples.iter().enumerate() {
            let result = monitor.observe(sample);
            match expected {
                Some((failing, failure)) if index >= failing => {
                    prop_assert_eq!(result, Err(failure));
                }
                _ => {
                    let missing = config.startup_samples().saturating_sub(index as u32 + 1);
                    let readiness = if missing == 0 {
                        Readiness::Operational
                    } else {
                        Readiness::StartingUp { remaining: missing }
                    };
                    prop_assert_eq!(result, Ok(readiness));
                }
            }
            prop_assert_eq!(monitor.readiness(), result);
            prop_assert_eq!(monitor.is_operational(), result == Ok(Readiness::Operational));
        }
        prop_assert_eq!(monitor.failure_count(), u32::from(expected.is_some()));
    }

    #[test]
    fn batches_equal_single_samples(
        (config, samples) in case(),
        split in any::<prop::sample::Index>(),
    ) {
        let mut single = HealthMonitor::new(config);
        for &sample in &samples {
            // The state is compared below.
            let _ = single.observe(sample);
        }
        let mut batched = HealthMonitor::new(config);
        let (first, second) = samples.split_at(split.index(samples.len() + 1));
        let _ = batched.observe_all(first.iter().copied());
        let result = batched.observe_all(second.iter().copied());
        prop_assert_eq!(result, single.readiness());
        prop_assert_eq!(batched.readiness(), single.readiness());
        prop_assert_eq!(batched.failure_count(), single.failure_count());
    }

    #[test]
    fn restart_equals_a_new_monitor((config, before) in case(), after in samples(3)) {
        let mut used = HealthMonitor::new(config);
        let _ = used.observe_all(before);
        used.restart();
        let mut new = HealthMonitor::new(config);
        for sample in after {
            prop_assert_eq!(used.observe(sample), new.observe(sample));
        }
    }

    #[test]
    fn stuck_sources_fail_within_the_first_window(
        bits in 1u32..=32,
        millibits in 1u32..=32_000,
        exponent in 20u32..=40,
        value in any::<u32>(),
    ) {
        if let Ok(config) = config(bits, millibits, exponent) {
            let value = value >> (32 - bits);
            let mut monitor = HealthMonitor::new(config);
            let window = vec![value; config.window() as usize];
            prop_assert!(monitor.observe_all(window).is_err());
        }
    }

    #[test]
    fn proportion_cutoff_matches_floating_point(
        (bits, millibits) in prop_oneof![
            (Just(1u32), 1u32..=1000),
            (Just(32u32), 1u32..=3000),
            (Just(32u32), 1u32..=32_000),
        ],
        exponent in 20u32..=40,
    ) {
        // The tolerance covers the rounding of the reference: ln(1024!) is about 6100,
        // so 1024 additions err by at most 1024 * 6100 * 2^-53 = 7e-10, and three such
        // values enter each term. The library's own error is below 2^-37 = 7.3e-12.
        let alpha = (-f64::from(exponent)).exp2();
        let (low, high) = (alpha * (1.0 - 1e-8), alpha * (1.0 + 1e-8));
        let window = if bits == 1 { 1024 } else { 512 };
        match config(bits, millibits, exponent) {
            Ok(config) => {
                let cutoff = config.proportion_cutoff();
                prop_assert_eq!(config.window(), window);
                prop_assert!((2..=window).contains(&cutoff));
                prop_assert!(binomial_tail(window, millibits, cutoff) <= high);
                if cutoff > 2 {
                    prop_assert!(binomial_tail(window, millibits, cutoff - 1) > low);
                }
            }
            Err(error) => {
                prop_assert_eq!(error, Error::EntropyTooLow);
                prop_assert!(binomial_tail(window, millibits, window) > low);
            }
        }
    }

    #[test]
    fn strict_cutoff_bounds_the_count_with_the_first_sample(
        (bits, millibits) in prop_oneof![
            (Just(1u32), 25u32..=1000),
            (Just(32u32), 81u32..=3000),
            (Just(32u32), 81u32..=32_000),
        ],
        exponent in 20u32..=40,
    ) {
        // The tolerance is that of the test above.
        let alpha = (-f64::from(exponent)).exp2();
        let (low, high) = (alpha * (1.0 - 1e-8), alpha * (1.0 + 1e-8));
        // Entropy below the limit is refused by `Config::new` and not of interest here.
        prop_assume!(bits != 1 || millibits * 1023 >= 1000 * exponent);
        let base = config(bits, millibits, exponent).unwrap();
        let strict = base.with_strict_proportion_cutoff().unwrap();
        let cutoff = strict.proportion_cutoff();
        let others = base.window() - 1;
        prop_assert!((2..=base.window()).contains(&cutoff));
        prop_assert!(binomial_tail(others, millibits, cutoff - 1) <= high);
        if cutoff > 2 {
            prop_assert!(binomial_tail(others, millibits, cutoff - 2) > low);
        }
        let step = cutoff - base.proportion_cutoff();
        prop_assert!(step <= 1);
        // Nothing else changes, and doing it twice makes no difference.
        prop_assert_eq!(strict.repetition_cutoff(), base.repetition_cutoff());
        prop_assert_eq!(strict.with_strict_proportion_cutoff(), Ok(strict));
    }

    #[test]
    fn repetition_cutoff_is_the_smallest_sufficient(
        millibits in 80u32..=32_000,
        exponent in 20u32..=40,
    ) {
        // alpha >= 2^(-H (C-1)) means 1000 a <= h (C - 1).
        let cutoff = config(32, millibits, exponent).unwrap().repetition_cutoff();
        prop_assert!(cutoff >= 2);
        prop_assert!(millibits * (cutoff - 1) >= 1000 * exponent);
        prop_assert!(millibits * (cutoff - 2) < 1000 * exponent);
    }

    #[test]
    fn cutoffs_are_monotonic(millibits in 80u32..32_000, exponent in 20u32..40) {
        let base = config(32, millibits, exponent).unwrap();
        let more_entropy = config(32, millibits + 1, exponent).unwrap();
        prop_assert!(more_entropy.repetition_cutoff() <= base.repetition_cutoff());
        prop_assert!(more_entropy.proportion_cutoff() <= base.proportion_cutoff());
        let fewer_alarms = config(32, millibits, exponent + 1).unwrap();
        prop_assert!(fewer_alarms.repetition_cutoff() >= base.repetition_cutoff());
        prop_assert!(fewer_alarms.proportion_cutoff() >= base.proportion_cutoff());
    }
}
