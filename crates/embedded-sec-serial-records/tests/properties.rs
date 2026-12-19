//! Property tests: arbitrary byte streams never panic, records stay bounded, and output is
//! independent of how the stream is chunked.

use embedded_sec_serial_records::{
    Delimiter, FrameEvent, LineConfig, LineFramer, OverflowPolicy, RecordFlags, Redaction,
    SlipDecoder,
};
use proptest::prelude::*;

const SECRETS: &[&[u8]] = &[b"password=", b"key="];

fn delimiter(i: u8) -> Delimiter {
    match i % 6 {
        0 => Delimiter::Lf,
        1 => Delimiter::CrLf,
        2 => Delimiter::Cr,
        3 => Delimiter::Nul,
        4 => Delimiter::AnyNewline,
        _ => Delimiter::Byte(b';'),
    }
}

/// Splits `data` at the given cut points (taken modulo the length, sorted, deduplicated).
fn chunks<'a>(data: &'a [u8], cuts: &[usize]) -> Vec<&'a [u8]> {
    let mut points: Vec<usize> = cuts.iter().map(|c| c % (data.len() + 1)).collect();
    points.sort_unstable();
    points.dedup();
    let mut out = Vec::new();
    let mut start = 0;
    for p in points {
        out.push(&data[start..p]);
        start = p;
    }
    out.push(&data[start..]);
    out
}

fn frame_lines(config: LineConfig<'_>, parts: &[&[u8]]) -> Vec<(Vec<u8>, RecordFlags)> {
    let mut f = LineFramer::<16>::new(config).unwrap();
    let mut out = Vec::new();
    for p in parts {
        f.feed(p, 0, |r| {
            assert!(r.data.len() <= 16);
            out.push((r.data.to_vec(), r.flags));
        });
    }
    if let Some(r) = f.flush(0) {
        out.push((r.data.to_vec(), r.flags));
    }
    out
}

fn slip_frames(parts: &[&[u8]]) -> Vec<Result<Vec<u8>, String>> {
    let mut d = SlipDecoder::<16>::new_unsynced().unwrap();
    let mut out = Vec::new();
    for p in parts {
        let mut rest: &[u8] = p;
        while !rest.is_empty() {
            let (used, ev) = d.poll(rest);
            assert!(used > 0 || ev.is_some());
            match ev {
                Some(FrameEvent::Frame(fr)) => {
                    assert!(fr.data.len() <= 16);
                    out.push(Ok(fr.data.to_vec()));
                }
                Some(FrameEvent::Error(e)) => out.push(Err(e.to_string())),
                Some(_) | None => {}
            }
            rest = &rest[used..];
        }
    }
    out
}

proptest! {
    #[test]
    fn line_framer_chunk_invariance(
        data in prop::collection::vec(prop_oneof![
            Just(b'\n'), Just(b'\r'), Just(0u8), Just(b';'), Just(b'='), Just(b' '),
            Just(b'p'), Just(b'k'), any::<u8>()
        ], 0..200),
        cuts in prop::collection::vec(any::<usize>(), 0..8),
        delim in any::<u8>(),
        split_policy in any::<bool>(),
        redact in any::<bool>(),
    ) {
        let mut config = LineConfig::new(delimiter(delim));
        if split_policy {
            config = config.with_overflow(OverflowPolicy::Split);
        }
        if redact {
            config = config.with_redaction(Redaction::new(SECRETS).unwrap().ascii_case_insensitive(true));
        }
        let whole = frame_lines(config, &[&data]);
        let parts = chunks(&data, &cuts);
        prop_assert_eq!(frame_lines(config, &parts), whole);
    }

    #[test]
    fn slip_chunk_invariance(
        data in prop::collection::vec(prop_oneof![
            Just(0xC0u8), Just(0xDBu8), Just(0xDCu8), Just(0xDDu8), any::<u8>()
        ], 0..200),
        cuts in prop::collection::vec(any::<usize>(), 0..8),
    ) {
        let whole = slip_frames(&[&data]);
        let parts = chunks(&data, &cuts);
        prop_assert_eq!(slip_frames(&parts), whole);
    }

    #[test]
    fn redaction_never_panics_and_masks_in_place(
        data in prop::collection::vec(any::<u8>(), 0..300),
        open in any::<bool>(),
    ) {
        let r = Redaction::new(SECRETS).unwrap();
        let mut copy = data.clone();
        let outcome = r.apply(&mut copy, open);
        prop_assert_eq!(copy.len(), data.len());
        // Every changed byte became the mask byte.
        for (a, b) in data.iter().zip(copy.iter()) {
            prop_assert!(a == b || *b == b'*');
        }
        prop_assert!(usize::from(outcome.values_masked) <= data.len());
    }
}
