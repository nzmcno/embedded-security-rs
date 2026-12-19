//! Statistics, clustering, unit estimation and segmentation through the public API.

mod common;

use common::{NEC_59_16, NEC_REPEAT, RC5_05_35};
use embedded_sec_ir_timing_analysis::{
    analyze, cluster, frames, statistics, AnalysisConfig, Clusters, Frame, Level, Pulse,
    PulseTrain, Tolerance, TrainAnalysis,
};

#[test]
fn nec_capture_summary() {
    // NEC frame, 40 ms gap, repeat code, 96 ms trailing gap.
    let mut d: Vec<u32> = NEC_59_16.to_vec();
    d.push(40_000);
    d.extend_from_slice(&NEC_REPEAT);
    d.push(96_000);
    let a: TrainAnalysis<8> = analyze(
        PulseTrain::alternating(&d, Level::Mark),
        &AnalysisConfig::default(),
    );
    assert_eq!(a.frames, 2);
    assert_eq!(a.stats.pulses, 72);
    assert_eq!(a.stats.marks.max_us, Some(9000));
    assert_eq!(a.stats.spaces.max_us, Some(96_000));
    assert_eq!(a.stats.glitches, 0);
    // In-frame classes: Mark 9000, Space 4500, Mark 560, Space 1690, Space 560, Space 2250.
    assert_eq!(a.clusters.len(), 6);
    assert_eq!(a.clusters.unclustered(), 0);
    // Unit: base 560; multiples 9000->16, 4500->8, 1690->3, 2250->4 (round(4.02)).
    // Fitted around 560-563 µs; the exact value depends on member counts, so only a range
    // is asserted.
    let unit = a.unit.unwrap();
    assert!((555..=565).contains(&unit.unit_us), "unit {}", unit.unit_us);
    assert!(unit.consistent);
}

#[test]
fn rc5_unit_is_half_bit() {
    let c: Clusters<4> = cluster(
        PulseTrain::alternating(&RC5_05_35, Level::Mark),
        Tolerance::DEFAULT,
    );
    // Classes: Mark 889, Space 889, Mark 1778, Space 1778 -> unit exactly 889.
    assert_eq!(c.len(), 4);
    let u = c.estimate_unit().unwrap();
    assert_eq!(u.unit_us, 889);
    assert_eq!(u.max_error_permille, 0);
}

#[test]
fn glitches_are_counted_and_excluded_from_classes() {
    let p = [
        Pulse::mark(560),
        Pulse::space(30),
        Pulse::mark(530),
        Pulse::space(560),
        Pulse::mark(0),
        Pulse::space(560),
        Pulse::mark(560),
    ];
    let t = PulseTrain::from_pulses(&p);
    let s = statistics(t, 100);
    assert_eq!(s.glitches, 2);
    assert_eq!(s.zero_duration, 1);
    let a: TrainAnalysis<4> = analyze(t, &AnalysisConfig::default());
    // Deglitched: Mark 1120, Space 1120 (560 + 0 + 560), Mark 560.
    assert_eq!(a.clusters.len(), 3);
}

#[test]
fn small_capacity_reports_unclustered() {
    let a: TrainAnalysis<2> = analyze(
        PulseTrain::alternating(&NEC_59_16, Level::Mark),
        &AnalysisConfig::default(),
    );
    assert_eq!(a.clusters.len(), 2);
    assert!(a.clusters.unclustered() > 0);
}

#[test]
fn frames_on_explicit_pulses() {
    let p = [
        Pulse::space(100_000),
        Pulse::mark(600),
        Pulse::space(600),
        Pulse::mark(600),
    ];
    let f: Vec<Frame> = frames(PulseTrain::from_pulses(&p), 10_000).collect();
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].start, f[0].end, f[0].gap_after_us), (1, 4, None));
}

#[test]
fn extreme_durations_do_not_panic() {
    let d = [u32::MAX, u32::MAX, 0, u32::MAX, 1];
    let t = PulseTrain::alternating(&d, Level::Space);
    let a: TrainAnalysis<3> = analyze(t, &AnalysisConfig::default());
    assert_eq!(a.stats.pulses, 5);
    let _ = a.unit;
}
