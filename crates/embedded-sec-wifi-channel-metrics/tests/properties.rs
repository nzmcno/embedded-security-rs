//! Property tests: arbitrary inputs never panic and invariants hold.

use embedded_sec_wifi_channel_metrics::{
    overlap_weight_permille, Band, Channel, ChannelMetrics, HistogramEdges, LevelStats,
    Observation, RankKey,
};
use proptest::prelude::*;

fn band_strategy() -> impl Strategy<Value = Band> {
    prop_oneof![Just(Band::Ghz2_4), Just(Band::Ghz5), Just(Band::Ghz6)]
}

proptest! {
    #[test]
    fn channel_new_never_panics(band in band_strategy(), n in any::<u8>()) {
        if let Ok(ch) = Channel::new(band, n) {
            prop_assert_eq!(ch.number(), n);
            prop_assert!(ch.center_freq_mhz() >= 2412);
            prop_assert!(ch.center_freq_mhz() <= 7115);
        }
    }

    #[test]
    fn overlap_is_bounded_and_symmetric(
        ba in band_strategy(), na in any::<u8>(),
        bb in band_strategy(), nb in any::<u8>(),
    ) {
        if let (Ok(a), Ok(b)) = (Channel::new(ba, na), Channel::new(bb, nb)) {
            let w = overlap_weight_permille(a, b);
            prop_assert!(w <= 1000);
            prop_assert_eq!(w, overlap_weight_permille(b, a));
            if a == b {
                prop_assert_eq!(w, 1000);
            }
        }
    }

    #[test]
    fn level_stats_mean_between_min_and_max(samples in proptest::collection::vec(any::<i16>(), 1..200)) {
        let mut s = LevelStats::new();
        for x in &samples {
            s.push(*x);
        }
        let min = i32::from(s.min().unwrap_or(0)) * 100;
        let max = i32::from(s.max().unwrap_or(0)) * 100;
        let mean = s.mean_centi().unwrap_or(0);
        prop_assert!(min <= mean && mean <= max);
        prop_assert!(s.variance_centi().is_some());
        prop_assert!(s.std_dev_centi().is_some());
        prop_assert_eq!(u64::from(s.count()), samples.len() as u64);
    }

    #[test]
    fn histogram_edges_never_panic(edges in any::<[i8; 4]>(), value in any::<i8>()) {
        if let Ok(e) = HistogramEdges::new(edges) {
            if let Some(i) = e.bucket_of(value) {
                prop_assert!(i < 4);
            }
        }
    }

    #[test]
    fn arbitrary_observation_streams_never_panic(
        events in proptest::collection::vec(
            (band_strategy(), any::<u8>(), any::<i8>(), proptest::option::of(any::<i8>()), any::<u64>()),
            0..300,
        ),
        window_ms in 1u32..=u32::MAX,
        now_ms in any::<u64>(),
    ) {
        let edges = HistogramEdges::new([-90, -70, -50]).unwrap();
        let mut m: ChannelMetrics<6, 3> = ChannelMetrics::new(edges, window_ms).unwrap();
        for (band, n, rssi, noise, t) in events {
            let Ok(ch) = Channel::new(band, n) else { continue };
            let Ok(mut obs) = Observation::new(ch, rssi, t) else { continue };
            if let Some(nf) = noise {
                match obs.with_noise_floor(nf) {
                    Ok(o) => obs = o,
                    Err(_) => continue,
                }
            }
            let _ = m.record(&obs);
            prop_assert!(m.len() <= 6);
        }
        // Iteration strictly ascending and every entry consistent.
        let mut prev: Option<Channel> = None;
        for e in m.iter() {
            if let Some(p) = prev {
                prop_assert!(p < e.channel());
            }
            prev = Some(e.channel());
            prop_assert!(e.first_seen_ms() <= e.last_seen_ms());
            prop_assert_eq!(e.histogram().total(), u64::from(e.observations()));
            prop_assert!(m.observations_in_window(e.channel(), now_ms) <= e.observations());
        }
        for key in [
            RankKey::Observations,
            RankKey::WindowedObservations,
            RankKey::Congestion,
            RankKey::WindowedCongestion,
            RankKey::MaxRssi,
        ] {
            let _ = m.busiest(Band::Ghz2_4.channels(), key, now_ms);
            let _ = m.quietest(Band::Ghz6.channels(), key, now_ms);
        }
    }
}
