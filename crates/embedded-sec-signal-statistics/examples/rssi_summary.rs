//! Summarises a synthetic RSSI series. Authored, not executed
//! (Validation: NOT_RUN). Host example (uses std for printing).

use embedded_sec_signal_statistics::{
    HysteresisDetector, MovingAverage, RunningStats, WindowPercentile, ONE_Q16,
};

fn q16(v: i64) -> f64 {
    v as f64 / ONE_Q16 as f64
}

fn main() {
    // Synthetic readings (dBm), with timestamps supplied by the caller (ms).
    let readings: [(u64, i8); 8] = [
        (0, -71),
        (100, -69),
        (200, -64),
        (300, -59),
        (400, -61),
        (500, -66),
        (600, -74),
        (700, -73),
    ];
    let mut stats = RunningStats::new();
    let mut sma: MovingAverage<4> = MovingAverage::new();
    let mut window: WindowPercentile<8> = WindowPercentile::new();
    let Ok(mut presence) = HysteresisDetector::new(-72, -62) else {
        return;
    };

    for &(t_ms, rssi) in &readings {
        stats.push(rssi);
        sma.push(rssi);
        window.push(rssi);
        if let Some(event) = presence.push(rssi, t_ms) {
            println!("{:?} at {} ms ({} dBm)", event.edge, event.at, event.value);
        }
    }

    if let (Ok(mean), Ok(sd)) = (stats.mean_q16(), stats.std_dev_q16()) {
        println!("mean {:.2} dBm, std dev {:.2} dB", q16(mean), sd as f64 / ONE_Q16 as f64);
    }
    if let Some(avg) = sma.average_q16() {
        println!("moving average (last 4): {:.2} dBm", q16(avg));
    }
    if let (Ok(p50), Ok(p90)) = (window.percentile(50), window.percentile(90)) {
        println!("median {p50} dBm, p90 {p90} dBm");
    }
}
