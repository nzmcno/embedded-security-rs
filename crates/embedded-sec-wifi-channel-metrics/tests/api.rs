//! Integration tests through the public API only. Synthetic data.

use embedded_sec_wifi_channel_metrics::{
    overlap_weight_permille, Band, Channel, ChannelMetrics, ChannelScore, Error, HistogramEdges,
    Observation, RankKey, MAX_CANDIDATES, RSSI_MAX_DBM, RSSI_MIN_DBM, WINDOW_BUCKETS,
};

fn g(n: u8) -> Channel {
    Channel::new(Band::Ghz2_4, n).expect("valid 2.4 GHz channel")
}

fn new_metrics() -> ChannelMetrics<14, 4> {
    let edges = HistogramEdges::new([-90, -80, -70, -60]).expect("increasing edges");
    ChannelMetrics::new(edges, 8_000).expect("non-zero window")
}

#[test]
fn constants_are_as_documented() {
    assert_eq!(RSSI_MIN_DBM, -127);
    assert_eq!(RSSI_MAX_DBM, 0);
    assert_eq!(WINDOW_BUCKETS, 8);
    assert_eq!(MAX_CANDIDATES, 256);
}

#[test]
fn invalid_inputs_are_typed_errors() {
    assert_eq!(
        Channel::new(Band::Ghz2_4, 0),
        Err(Error::InvalidChannel {
            band: Band::Ghz2_4,
            number: 0
        })
    );
    assert_eq!(
        Channel::new(Band::Ghz5, 38),
        Err(Error::InvalidChannel {
            band: Band::Ghz5,
            number: 38
        })
    );
    assert_eq!(
        Observation::new(g(1), 10, 0),
        Err(Error::RssiOutOfRange(10))
    );
    assert_eq!(
        HistogramEdges::new([-60, -70]),
        Err(Error::InvalidHistogramEdges)
    );
    let edges = HistogramEdges::new([-80]).expect("edges");
    assert!(matches!(
        ChannelMetrics::<1, 1>::new(edges, 0),
        Err(Error::InvalidWindow)
    ));
}

#[test]
fn error_implements_core_error() {
    fn assert_error<E: core::error::Error>(_: &E) {}
    assert_error(&Error::CapacityExhausted);
    assert_eq!(
        Error::InvalidWindow.to_string(),
        "window length must be non-zero"
    );
}

#[test]
fn survey_of_three_channels() {
    let mut m = new_metrics();
    // Synthetic survey: channel 1 busy and strong, 6 moderate, 11 quiet.
    let plan: [(u8, i8, u64); 7] = [
        (1, -45, 0),
        (1, -47, 100),
        (1, -49, 200),
        (2, -85, 300),
        (6, -72, 400),
        (6, -74, 500),
        (11, -91, 600),
    ];
    for (n, rssi, t) in plan {
        let obs = Observation::new(g(n), rssi, t)
            .and_then(|o| o.with_noise_floor(-95))
            .expect("valid synthetic observation");
        m.record(&obs).expect("capacity 14 is enough");
    }
    assert_eq!(m.len(), 4);

    let ch1 = m.get(g(1)).expect("tracked");
    assert_eq!(ch1.observations(), 3);
    assert_eq!(ch1.rssi().min(), Some(-49));
    assert_eq!(ch1.rssi().max(), Some(-45));
    // mean of -45, -47, -49 = -47.00
    assert_eq!(ch1.rssi().mean_centi(), Some(-4700));
    // deviations 2, 0, -2 -> population variance 8/3 = 2.666… -> 266.67 -> 267
    assert_eq!(ch1.rssi().variance_centi(), Some(267));
    // SNR = rssi + 95: 50, 48, 46 -> mean 48.00
    assert_eq!(ch1.snr().mean_centi(), Some(4800));
    // -45, -47, -49 are all >= -60: last bucket
    assert_eq!(ch1.histogram().counts(), &[0, 0, 0, 3]);

    let ch11 = m.get(g(11)).expect("tracked");
    assert_eq!(ch11.histogram().below_range(), 1);

    // Congestion per heuristic (milli-observations); tracked counts are
    // ch1 = 3, ch2 = 1, ch6 = 2, ch11 = 1.
    // ch1  = 3*1000 + 1*800 (ch2, Δ1) + 0 (ch6, Δ5)            = 3800
    // ch6  = 0 (ch1, Δ5) + 1*200 (ch2, Δ4) + 2*1000 + 0 (ch11) = 2200
    // ch11 = 0 (ch6, Δ5) + 1*1000                              = 1000
    assert_eq!(m.score(g(1), RankKey::Congestion, 0), 3800);
    assert_eq!(m.score(g(6), RankKey::Congestion, 0), 2200);
    assert_eq!(m.score(g(11), RankKey::Congestion, 0), 1000);

    let trio = [g(1), g(6), g(11)];
    assert_eq!(
        m.quietest(trio, RankKey::Congestion, 0),
        Some(ChannelScore {
            channel: g(11),
            score: 1000
        })
    );
    assert_eq!(
        m.busiest(trio, RankKey::Observations, 0),
        Some(ChannelScore {
            channel: g(1),
            score: 3
        })
    );
}

#[test]
fn windowed_ranking_follows_caller_clock() {
    let mut m = new_metrics();
    // Old burst on channel 1, recent single observation on channel 11.
    for t in 0..5u64 {
        m.record(&Observation::new(g(1), -60, t).expect("valid"))
            .expect("recorded");
    }
    m.record(&Observation::new(g(11), -60, 20_000).expect("valid"))
        .expect("recorded");
    // At t = 20 000 the channel-1 burst (bucket 0) is long outside the window.
    assert_eq!(m.observations_in_window(g(1), 20_000), 0);
    assert_eq!(m.observations_in_window(g(11), 20_000), 1);
    assert_eq!(
        m.busiest([g(1), g(11)], RankKey::WindowedObservations, 20_000)
            .map(|s| s.channel),
        Some(g(11))
    );
    // Lifetime totals still favour channel 1.
    assert_eq!(
        m.busiest([g(1), g(11)], RankKey::Observations, 20_000)
            .map(|s| s.channel),
        Some(g(1))
    );
}

#[test]
fn multi_band_observations_do_not_interact() {
    let mut m = new_metrics();
    let ch36 = Channel::new(Band::Ghz5, 36).expect("valid");
    let ch6g = Channel::new(Band::Ghz6, 1).expect("valid");
    m.record(&Observation::new(ch36, -70, 0).expect("valid"))
        .expect("recorded");
    m.record(&Observation::new(ch6g, -70, 0).expect("valid"))
        .expect("recorded");
    assert_eq!(m.score(g(1), RankKey::Congestion, 0), 0);
    assert_eq!(m.score(ch36, RankKey::Congestion, 0), 1000);
    assert_eq!(overlap_weight_permille(ch36, ch6g), 0);
    assert_eq!(
        m.quietest(Band::Ghz5.channels(), RankKey::Congestion, 0)
            .map(|s| s.channel),
        Channel::new(Band::Ghz5, 40).ok()
    );
}

#[test]
fn display_formats() {
    assert_eq!(g(6).to_string(), "2.4 GHz ch 6");
    assert_eq!(Band::Ghz6.to_string(), "6 GHz");
}
