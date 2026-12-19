//! Property tests: no panics on arbitrary input, and decode round trips of test layouts under
//! bounded jitter.

mod common;

use embedded_sec_ir_timing_analysis::nec::NecMessage;
use embedded_sec_ir_timing_analysis::rc5::Rc5Frame;
use embedded_sec_ir_timing_analysis::{
    analyze, frames, identify, nec, rc5, sirc, statistics, AnalysisConfig, Deglitch, Level,
    PulseTrain, Tolerance, TrainAnalysis,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn arbitrary_trains_never_panic(
        d in prop::collection::vec(any::<u32>(), 0..300),
        first_mark in any::<bool>(),
        percent in 0u8..=50,
        floor in 0u32..5_000,
        glitch in 0u32..1_000,
        gap in 1_000u32..200_000,
    ) {
        let first = if first_mark { Level::Mark } else { Level::Space };
        let t = PulseTrain::alternating(&d, first);
        let tol = Tolerance::new(percent, floor).unwrap();
        let cfg = AnalysisConfig::new(tol, glitch, gap).unwrap();
        let s = statistics(t, glitch);
        prop_assert_eq!(s.pulses as usize, d.len());
        let a: TrainAnalysis<6> = analyze(t, &cfg);
        prop_assert!(a.clusters.len() <= 6);
        let mut covered = 0usize;
        for f in frames(t, gap) {
            prop_assert!(f.start < f.end && f.end <= d.len());
            prop_assert!(f.start >= covered);
            covered = f.end;
            let sub = t.frame(&f).unwrap();
            let _ = identify(sub, &cfg);
        }
        let _ = nec::decode(Deglitch::new(t, glitch), tol);
        let _ = rc5::decode(t, tol);
        let _ = sirc::decode(t, tol);
    }

    #[test]
    fn nec_round_trip_with_jitter(
        raw in any::<u32>(),
        j in prop::collection::vec(-15i32..=15, 1..67),
    ) {
        let d = common::jitter(&common::nec_layout(raw), &j);
        let out = nec::decode(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT).unwrap();
        match out.value {
            NecMessage::Frame(f) => prop_assert_eq!(f.raw, raw),
            other => prop_assert!(false, "unexpected {:?}", other),
        }
    }

    #[test]
    fn rc5_round_trip_with_jitter(
        low in 0u16..(1 << 13),
        j in prop::collection::vec(-15i32..=15, 1..28),
    ) {
        let bits = low | (1 << 13);
        let d = common::jitter(&common::rc5_layout(bits), &j);
        let out = rc5::decode(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT).unwrap();
        prop_assert_eq!(out.value, Rc5Frame::from_bits(bits));
    }

    #[test]
    fn rc5_round_trip_with_trailing_gap(
        low in 0u16..(1 << 13),
        gap in rc5::MIN_TRAILING_GAP_US..=200_000u32,
    ) {
        let bits = low | (1 << 13);
        let mut d = common::rc5_layout(bits);
        d.push(gap);
        let out = rc5::decode(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT).unwrap();
        prop_assert_eq!(out.value, Rc5Frame::from_bits(bits));
    }

    #[test]
    fn sirc_round_trip_with_jitter(
        raw in any::<u32>(),
        count_idx in 0usize..3,
        j in prop::collection::vec(-15i32..=15, 1..41),
    ) {
        let count = [12u32, 15, 20][count_idx];
        let mask = (1u32 << count) - 1;
        let d = common::jitter(&common::sirc_layout(raw & mask, count), &j);
        let out = sirc::decode(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT).unwrap();
        prop_assert_eq!(u32::from(out.value.command), raw & 0x7F);
    }
}
