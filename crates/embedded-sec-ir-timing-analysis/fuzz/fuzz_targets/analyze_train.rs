#![no_main]
//! Interprets the fuzz input as little-endian u16 durations (first byte selects the first
//! level and tolerance) and runs every analysis entry point. Asserts only "no panic" plus
//! cheap structural invariants.

use embedded_sec_ir_timing_analysis::{
    analyze, frames, identify, nec, rc5, sirc, statistics, AnalysisConfig, Deglitch, Level,
    PulseTrain, Tolerance, TrainAnalysis,
};
use libfuzzer_sys::fuzz_target;

const MAX_PULSES: usize = 1024;

fuzz_target!(|data: &[u8]| {
    let Some((&control, rest)) = data.split_first() else {
        return;
    };
    let mut durations = [0u32; MAX_PULSES];
    let mut n = 0;
    for chunk in rest.chunks_exact(2).take(MAX_PULSES) {
        // Scale by 4 to reach realistic IR durations (up to ~262 ms).
        durations[n] = u32::from(u16::from_le_bytes([chunk[0], chunk[1]])) * 4;
        n += 1;
    }
    let first = if control & 1 == 0 { Level::Mark } else { Level::Space };
    let percent = (control >> 1) % 51;
    let Ok(tolerance) = Tolerance::new(percent, u32::from(control)) else {
        return;
    };
    let Ok(config) = AnalysisConfig::new(tolerance, 100, 10_000) else {
        return;
    };
    let train = PulseTrain::alternating(&durations[..n], first);

    let stats = statistics(train, config.glitch_threshold_us);
    assert_eq!(stats.pulses as usize, n);
    let summary: TrainAnalysis<8> = analyze(train, &config);
    assert!(summary.clusters.len() <= 8);
    for frame in frames(train, config.frame_gap_us) {
        assert!(frame.start < frame.end && frame.end <= n);
        if let Some(sub) = train.frame(&frame) {
            let _ = identify(sub, &config);
        }
    }
    let _ = nec::decode(Deglitch::new(train, 0), tolerance);
    let _ = rc5::decode(train, tolerance);
    let _ = sirc::decode(train, tolerance);
});
