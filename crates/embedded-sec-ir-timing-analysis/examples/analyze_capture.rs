//! Analyses a small synthetic capture (NEC repeat code followed by a SIRC message) and prints
//! the diagnostics. Durations are synthetic, laid out from public timing descriptions.

use embedded_sec_ir_timing_analysis::{
    analyze, frames, identify, AnalysisConfig, Identification, Level, PulseTrain, TrainAnalysis,
};

fn main() {
    // NEC repeat code, 40 ms gap, SIRC 12-bit (address 1, command 19), 25 ms gap.
    let durations: [u32; 30] = [
        9000, 2250, 560, 40_000, //
        2400, 600, 1200, 600, 1200, 600, 600, 600, 600, 600, 1200, 600, 600, 600, 600, 600,
        1200, 600, 600, 600, 600, 600, 600, 600, 600, 25_000,
    ];
    let train = PulseTrain::alternating(&durations, Level::Mark);
    let config = AnalysisConfig::default();

    let summary: TrainAnalysis<8> = analyze(train, &config);
    println!(
        "pulses={} marks={} spaces={} glitches={} frames={}",
        summary.stats.pulses,
        summary.stats.marks.count,
        summary.stats.spaces.count,
        summary.stats.glitches,
        summary.frames
    );
    for c in summary.clusters.as_slice() {
        println!(
            "class {:?}: center={}us count={} range={}..={}",
            c.level(),
            c.center_us(),
            c.count(),
            c.min_us(),
            c.max_us()
        );
    }
    if let Some(unit) = summary.unit {
        println!(
            "unit≈{}us consistent={} max_error={}‰",
            unit.unit_us, unit.consistent, unit.max_error_permille
        );
    }

    for frame in frames(train, config.frame_gap_us) {
        let Some(sub) = train.frame(&frame) else { continue };
        match identify(sub, &config) {
            Identification::Known(m) => println!(
                "frame {}..{}: {:?} confidence={}",
                frame.start,
                frame.end,
                m.decoded,
                m.confidence.value()
            ),
            Identification::Unknown(r) => println!(
                "frame {}..{}: unknown (nec: {}, rc5: {}, sirc: {})",
                frame.start, frame.end, r.nec, r.rc5, r.sirc
            ),
            _ => println!("frame {}..{}: unrecognised outcome", frame.start, frame.end),
        }
    }
}
