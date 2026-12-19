//! Integration tests through the public API only.
//! Authored, not executed (Validation: NOT_RUN).

use embedded_sec_signal_statistics::{
    isqrt_u128, EdgeHistogram, Edge, Ema, Error, HysteresisDetector, LevelCrossings,
    MovingAverage, RunningStats, WindowPercentile, ONE_Q16,
};
use proptest::prelude::*;

#[test]
fn rssi_like_session() {
    // Synthetic RSSI readings in dBm (i8).
    let rssi: [i8; 10] = [-70, -68, -72, -65, -60, -58, -61, -75, -80, -69];
    let mut stats = RunningStats::new();
    let mut sma: MovingAverage<4> = MovingAverage::new();
    let mut pct: WindowPercentile<10> = WindowPercentile::new();
    let mut hyst = HysteresisDetector::new(-72, -62).unwrap();
    let mut events = 0;
    for (i, &r) in rssi.iter().enumerate() {
        stats.push(r);
        sma.push(r);
        pct.push(r);
        if hyst.push(r, i as u64).is_some() {
            events += 1;
        }
    }
    assert_eq!(stats.count(), 10);
    assert_eq!(stats.min(), Some(-80));
    assert_eq!(stats.max(), Some(-58));
    assert_eq!(stats.peak_to_peak(), Some(22));
    // Sum = -678 -> mean -67.8 -> floor -68.
    assert_eq!(stats.sum(), Ok(-678));
    assert_eq!(stats.mean(), Ok(-68));
    // Last four: -61, -75, -80, -69 = -285 / 4 = -71.25 -> floor -72.
    assert_eq!(sma.average(), Some(-72));
    // Sorted: -80 -75 -72 -70 -69 -68 -65 -61 -60 -58; p50 rank 5 = -69.
    assert_eq!(pct.median(), Ok(-69));
    // Hysteresis (-72 / -62): -70 Unknown; -72 -> Low (no event);
    // -60 -> Rising; -75 -> Falling. Two events.
    assert_eq!(events, 2);
    assert_eq!(hyst.rising_count(), 1);
    assert_eq!(hyst.falling_count(), 1);
}

#[test]
fn jitter_from_caller_timestamps() {
    // Caller-supplied event timestamps in microseconds; statistics on deltas.
    let ts: [u32; 6] = [0, 1000, 2003, 2998, 4001, 5000];
    let mut s = RunningStats::new();
    for pair in ts.windows(2) {
        if let [a, b] = pair {
            s.push(b.wrapping_sub(*a));
        }
    }
    // Deltas 1000, 1003, 995, 1003, 999: sum 5000, mean exactly 1000.
    assert_eq!(s.mean_q16(), Ok(1000 * ONE_Q16));
    // Deviations from 1000: 0, 3, -5, 3, -1 -> Σd² = 44 -> var = 44/5 = 8.8.
    // floor(8.8 * 65536) = 576716.
    assert_eq!(s.population_variance_q16(), Ok(576_716));
}

#[test]
fn adc_histogram_and_crossings() {
    let edges = [1024i64, 2048, 3072];
    let mut counts = [0u32; 4];
    let mut h = EdgeHistogram::new(&edges, &mut counts).unwrap();
    let adc: [u16; 8] = [100, 1500, 2047, 2048, 2500, 3071, 3072, 4095];
    h.push_slice(&adc);
    assert_eq!(h.counts(), &[1, 2, 3, 2]);

    let mut mid = LevelCrossings::new(2048);
    mid.push_slice(&adc);
    // Sides: - - - (on level) + + + + -> one crossing.
    assert_eq!(mid.count(), 1);
}

#[test]
fn errors_are_typed() {
    assert_eq!(HysteresisDetector::new(1, 1), Err(Error::InvalidThresholds));
    assert_eq!(Ema::new(0), Err(Error::InvalidParameter));
    assert_eq!(RunningStats::new().mean(), Err(Error::Empty));
    let mut c = [0u32; 2];
    assert_eq!(EdgeHistogram::new(&[1, 2], &mut c).err(), Some(Error::LengthMismatch));
}

#[test]
fn hysteresis_event_contents() {
    let mut h = HysteresisDetector::new(0, 100).unwrap();
    assert_eq!(h.push(-1i32, 10), None);
    let e = h.push(150i32, 42).unwrap();
    assert_eq!(e.edge, Edge::Rising);
    assert_eq!(e.at, 42);
    assert_eq!(e.value, 150);
}

#[test]
fn isqrt_is_exported() {
    assert_eq!(isqrt_u128(1_000_000), 1000);
}

proptest! {
    #[test]
    fn running_stats_never_panic_and_mean_is_bounded(
        xs in proptest::collection::vec(any::<i32>(), 1..500)
    ) {
        let mut s = RunningStats::new();
        s.push_slice(&xs);
        let min = s.min().unwrap();
        let max = s.max().unwrap();
        let mean = s.mean_q16().unwrap();
        prop_assert!(mean >= min * ONE_Q16);
        prop_assert!(mean <= max * ONE_Q16);
        prop_assert!(s.population_variance_q16().is_ok());
        prop_assert!(s.std_dev_q16().is_ok());
        prop_assert!(s.rms_q16().is_ok());
        prop_assert!(!s.is_overflowed());
        if xs.len() >= 2 {
            prop_assert!(s.sample_variance_q16().unwrap() >= s.population_variance_q16().unwrap());
        }
    }

    #[test]
    fn sma_and_percentile_stay_within_window_range(
        xs in proptest::collection::vec(any::<i16>(), 1..300)
    ) {
        let mut sma: MovingAverage<8> = MovingAverage::new();
        let mut pct: WindowPercentile<8> = WindowPercentile::new();
        for &x in &xs {
            sma.push(x);
            pct.push(x);
        }
        let tail = &xs[xs.len().saturating_sub(8)..];
        let lo = i64::from(*tail.iter().min().unwrap());
        let hi = i64::from(*tail.iter().max().unwrap());
        let avg = sma.average().unwrap();
        prop_assert!(lo <= avg && avg <= hi);
        prop_assert_eq!(pct.min(), Some(lo));
        prop_assert_eq!(pct.max(), Some(hi));
        prop_assert_eq!(pct.len(), tail.len());
        let sorted = pct.sorted();
        prop_assert!(sorted.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn ema_stays_within_input_range(
        xs in proptest::collection::vec(any::<i32>(), 1..300),
        alpha in 1u32..=65_536,
    ) {
        let mut e = Ema::new(alpha).unwrap();
        let lo = i64::from(*xs.iter().min().unwrap()) * ONE_Q16;
        let hi = i64::from(*xs.iter().max().unwrap()) * ONE_Q16;
        for &x in &xs {
            let v = e.push(x);
            prop_assert!(lo <= v && v <= hi);
        }
    }

    #[test]
    fn hysteresis_events_alternate(
        xs in proptest::collection::vec(any::<i16>(), 0..400),
        low in -1000i64..0,
        gap in 1i64..1000,
    ) {
        let mut h = HysteresisDetector::new(low, low + gap).unwrap();
        let mut last: Option<Edge> = None;
        for (i, &x) in xs.iter().enumerate() {
            if let Some(ev) = h.push(x, i as u64) {
                prop_assert_ne!(Some(ev.edge), last);
                last = Some(ev.edge);
            }
        }
        let diff = h.rising_count().abs_diff(h.falling_count());
        prop_assert!(diff <= 1);
    }
}
