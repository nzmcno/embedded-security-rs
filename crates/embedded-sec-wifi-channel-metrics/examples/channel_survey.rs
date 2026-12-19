//! Host-side example: summarise a synthetic 2.4 GHz survey and pick the
//! quietest of the non-overlapping channels 1, 6 and 11.
//!
//! All values are synthetic. Not executed in the authoring phase.

use embedded_sec_wifi_channel_metrics::{
    Band, Channel, ChannelMetrics, Error, HistogramEdges, Observation, RankKey,
};

fn main() -> Result<(), Error> {
    let edges = HistogramEdges::new([-90, -80, -70, -60])?;
    let mut metrics: ChannelMetrics<14, 4> = ChannelMetrics::new(edges, 8_000)?;

    // (channel, rssi dBm, noise floor dBm, timestamp ms)
    let survey: [(u8, i8, i8, u64); 6] = [
        (1, -52, -95, 0),
        (1, -55, -95, 120),
        (3, -78, -94, 250),
        (6, -67, -96, 400),
        (11, -88, -95, 610),
        (11, -86, -95, 900),
    ];
    for (number, rssi, noise, t) in survey {
        let obs = Observation::new(Channel::new(Band::Ghz2_4, number)?, rssi, t)?
            .with_noise_floor(noise)?;
        metrics.record(&obs)?;
    }

    for entry in metrics.iter() {
        println!(
            "{}: n={} mean_centi_dbm={:?} snr_mean_centi_db={:?} hist={:?}",
            entry.channel(),
            entry.observations(),
            entry.rssi().mean_centi(),
            entry.snr().mean_centi(),
            entry.histogram().counts(),
        );
    }

    let candidates = [
        Channel::new(Band::Ghz2_4, 1)?,
        Channel::new(Band::Ghz2_4, 6)?,
        Channel::new(Band::Ghz2_4, 11)?,
    ];
    if let Some(best) = metrics.quietest(candidates, RankKey::Congestion, 1_000) {
        println!(
            "quietest of 1/6/11 by overlap-weighted congestion: {} (score {} milli-observations)",
            best.channel, best.score
        );
    }
    Ok(())
}
