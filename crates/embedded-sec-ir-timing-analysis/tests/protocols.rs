//! Protocol decoding and identification through the public API.

mod common;

use common::{jitter, NEC_59_16, NEC_REPEAT, RC5_05_35, SIRC_01_19};
use embedded_sec_ir_timing_analysis::nec::{NecKind, NecMessage};
use embedded_sec_ir_timing_analysis::sirc::SircVariant;
use embedded_sec_ir_timing_analysis::{
    frames, identify, nec, rc5, sirc, AnalysisConfig, DecodeError, Decoded, Deglitch,
    Identification, Level, Protocol, Pulse, PulseTrain, Tolerance,
};

fn train(d: &[u32]) -> PulseTrain<'_> {
    PulseTrain::alternating(d, Level::Mark)
}

#[test]
fn nec_sb_projects_example_values() {
    let out = nec::decode(train(&NEC_59_16), Tolerance::DEFAULT).unwrap();
    let NecMessage::Frame(f) = out.value else {
        panic!("expected data frame");
    };
    assert_eq!(f.kind, NecKind::Standard);
    assert_eq!(f.address, 0x59);
    assert_eq!(f.command, 0x16);
    assert_eq!(out.fit.pulses_checked, 67);
    // 560 vs 563 nominal: 3 * 1000 / 563 = 5 permille is the largest deviation.
    assert_eq!(out.fit.max_deviation_permille, 5);
}

#[test]
fn identify_each_example() {
    let cfg = AnalysisConfig::default();
    let cases: [(&[u32], Protocol); 4] = [
        (&NEC_59_16, Protocol::Nec),
        (&NEC_REPEAT, Protocol::Nec),
        (&RC5_05_35, Protocol::Rc5),
        (&SIRC_01_19, Protocol::Sirc),
    ];
    for (d, protocol) in cases {
        let id = identify(train(d), &cfg);
        let m = id.known().copied().expect("known protocol");
        assert_eq!(m.decoded.protocol(), protocol);
    }
    let m = identify(train(&RC5_05_35), &cfg).known().copied().unwrap();
    match m.decoded {
        Decoded::Rc5(f) => {
            assert_eq!(f.address, 5);
            assert_eq!(f.command, 0x35);
            assert!(!f.toggle);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(m.confidence.value() >= 90);
    let m = identify(train(&SIRC_01_19), &cfg).known().copied().unwrap();
    match m.decoded {
        Decoded::Sirc(f) => {
            assert_eq!(f.variant, SircVariant::Bits12);
            assert_eq!(f.address, 1);
            assert_eq!(f.command, 19);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn whole_capture_segmented_and_identified() {
    // NEC frame, gap, NEC repeat, gap, RC-5, gap, SIRC, trailing gap. Every block starts and
    // ends with a mark, so the alternating layout stays consistent.
    let mut d: Vec<u32> = Vec::new();
    d.extend_from_slice(&NEC_59_16);
    d.push(40_000);
    d.extend_from_slice(&NEC_REPEAT);
    d.push(96_000);
    d.extend_from_slice(&RC5_05_35);
    d.push(89_000);
    d.extend_from_slice(&SIRC_01_19);
    d.push(20_000);
    let t = train(&d);
    let cfg = AnalysisConfig::default();
    let found: Vec<Decoded> = frames(t, cfg.frame_gap_us)
        .filter_map(|f| t.frame(&f))
        .filter_map(|sub| identify(sub, &cfg).known().map(|m| m.decoded))
        .collect();
    assert_eq!(found.len(), 4);
    assert!(matches!(found[0], Decoded::Nec(_)));
    assert_eq!(found[1], Decoded::NecRepeat);
    assert!(matches!(found[2], Decoded::Rc5(_)));
    assert!(matches!(found[3], Decoded::Sirc(_)));
}

#[test]
fn nec_with_twenty_percent_stretch_still_decodes() {
    // All pulses +20 %: 10800/5400 leader, 672 marks, 672/2028 spaces; all inside ±25 %.
    let d = jitter(&NEC_59_16, &[20]);
    let id = identify(train(&d), &AnalysisConfig::default());
    let m = id.known().copied().unwrap();
    assert!(matches!(m.decoded, Decoded::Nec(f) if f.address == 0x59 && f.command == 0x16));
    // Mean deviation ~20 % -> 100 - 2 * 20 = 60 (+/- rounding of the 563 nominal).
    assert!(m.confidence.value() <= 62 && m.confidence.value() >= 56);
}

#[test]
fn nec_broken_space_reports_index() {
    let mut d = NEC_59_16;
    // Index 11 is the space of bit 4 (indices 2 + 2k are marks, 3 + 2k spaces).
    d[11] = 3000;
    assert_eq!(
        nec::decode(train(&d), Tolerance::DEFAULT),
        Err(DecodeError::TimingMismatch { index: 11 })
    );
    match identify(train(&d), &AnalysisConfig::default()) {
        Identification::Unknown(r) => {
            assert_eq!(r.nec, DecodeError::TimingMismatch { index: 11 });
            assert_eq!(r.sirc, DecodeError::LeaderMismatch);
        }
        Identification::Known(m) => panic!("unexpected {m:?}"),
        _ => panic!("unexpected variant"),
    }
}

#[test]
fn nec_command_check_failure_caps_confidence() {
    let mut d = NEC_59_16;
    // Bit 24 is the first bit of the inverted command byte; its space is at 3 + 2 * 24 = 51.
    // Turning 1 into 0 makes the byte 0xE8, which is not !0x16.
    d[51] = 560;
    let m = identify(train(&d), &AnalysisConfig::default())
        .known()
        .copied()
        .unwrap();
    let Decoded::Nec(f) = m.decoded else {
        panic!("expected NEC");
    };
    assert_eq!(f.kind, NecKind::CommandCheckFailed);
    assert!(m.confidence.value() <= 40);
}

#[test]
fn extended_nec_address() {
    // Address bytes 0x34, 0x12 (not inverses), command 0x16 / 0xE9.
    let d = common::nec_layout(0xE916_1234);
    let out = nec::decode(train(&d), Tolerance::DEFAULT).unwrap();
    let NecMessage::Frame(f) = out.value else {
        panic!("expected data frame");
    };
    assert_eq!(f.kind, NecKind::ExtendedAddress);
    assert_eq!(f.address, 0x1234);
}

#[test]
fn glitch_inside_mark_is_merged_before_decoding() {
    // Split the leader mark 9000 into 4480 + 40 (space glitch) + 4480.
    let mut p: Vec<Pulse> = Vec::new();
    p.push(Pulse::mark(4480));
    p.push(Pulse::space(40));
    p.push(Pulse::mark(4480));
    // Remaining NEC pulses after the leader mark: odd indices are spaces.
    for (i, &d) in NEC_59_16.iter().enumerate().skip(1) {
        let level = if i % 2 == 0 { Level::Mark } else { Level::Space };
        p.push(Pulse { level, duration_us: d });
    }
    let raw = PulseTrain::from_pulses(&p);
    // Without deglitching the leader is 4480 -> mismatch.
    assert_eq!(nec::decode(raw, Tolerance::DEFAULT), Err(DecodeError::LeaderMismatch));
    // With deglitching: 4480 + 40 + 4480 = 9000.
    let out = nec::decode(Deglitch::new(raw, 100), Tolerance::DEFAULT).unwrap();
    assert!(matches!(out.value, NecMessage::Frame(f) if f.address == 0x59));
    // identify() deglitches with the configured threshold.
    assert!(identify(raw, &AnalysisConfig::default()).known().is_some());
}

#[test]
fn decoders_reject_each_other() {
    assert_eq!(
        rc5::decode(train(&NEC_59_16), Tolerance::DEFAULT),
        Err(DecodeError::TimingMismatch { index: 0 })
    );
    assert_eq!(
        sirc::decode(train(&RC5_05_35), Tolerance::DEFAULT),
        Err(DecodeError::LeaderMismatch)
    );
    assert_eq!(
        nec::decode(train(&SIRC_01_19), Tolerance::DEFAULT),
        Err(DecodeError::LeaderMismatch)
    );
}

#[test]
fn rc5_final_space_must_be_an_inter_frame_gap() {
    let min = rc5::MIN_TRAILING_GAP_US;
    assert_eq!(min, 4 * rc5::HALF_BIT_US);
    // Frame ends on a mark (no trailing space): accepted, as before.
    assert!(rc5::decode(train(&RC5_05_35), Tolerance::DEFAULT).is_ok());
    for (gap, ok) in [(89_000, true), (min, true), (min - 1, false), (1778, false), (889, false)] {
        let mut d = RC5_05_35.to_vec();
        d.push(gap);
        let result = rc5::decode(train(&d), Tolerance::DEFAULT);
        if ok {
            let f = result.unwrap().value;
            assert_eq!((f.address, f.command), (5, 0x35), "gap {gap}");
        } else {
            assert_eq!(result, Err(DecodeError::Truncated), "gap {gap}");
        }
    }
    // Through identify(): a 2 ms final space is above the 100 µs glitch threshold, so it
    // reaches the decoder and RC-5 reports truncation; NEC and SIRC reject the leader.
    let mut d = RC5_05_35.to_vec();
    d.push(2000);
    match identify(train(&d), &AnalysisConfig::default()) {
        Identification::Unknown(r) => assert_eq!(r.rc5, DecodeError::Truncated),
        Identification::Known(m) => panic!("unexpected {m:?}"),
        _ => panic!("unexpected variant"),
    }
}

#[test]
fn rc5_last_bit_zero_layout_and_gap() {
    // S1=1 S2=1 T=0 addr=00101 cmd=110100: the last bit is 0, its idle half merges into the gap.
    let bits = 0b11_0_00101_110100;
    let mut d = common::rc5_layout(bits);
    assert_eq!(d.last(), Some(&889));
    let f = rc5::decode(train(&d), Tolerance::DEFAULT).unwrap().value;
    assert_eq!(f.command, 0x34);
    // Idle second half plus a pause of the SB-Projects order (~89 ms).
    d.push(889 + 89_000);
    assert!(rc5::decode(train(&d), Tolerance::DEFAULT).is_ok());
    // Only the idle second half was captured: truncated.
    if let Some(last) = d.last_mut() {
        *last = 889;
    }
    assert_eq!(rc5::decode(train(&d), Tolerance::DEFAULT), Err(DecodeError::Truncated));
}

#[test]
fn rc5_layout_fixture_matches_literal() {
    // S1=1 S2=1 T=0 addr=00101 cmd=110101.
    assert_eq!(common::rc5_layout(0b11_0_00101_110101), RC5_05_35.to_vec());
    assert_eq!(common::sirc_layout(147, 12), SIRC_01_19.to_vec());
    assert_eq!(common::nec_layout(0xE916_A659), NEC_59_16.to_vec());
}
