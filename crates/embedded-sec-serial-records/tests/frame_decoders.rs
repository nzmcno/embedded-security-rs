//! SLIP (and, with feature `cobs`, COBS) decoding through the public API.

use embedded_sec_serial_records::{FrameError, FrameEvent, SlipDecoder, SLIP_END, SLIP_ESC};

type Event = Result<Vec<u8>, FrameError>;

fn slip_events<const N: usize>(chunks: &[&[u8]]) -> Vec<Event> {
    let mut d = SlipDecoder::<N>::new().unwrap();
    let mut out = Vec::new();
    for chunk in chunks {
        let mut rest: &[u8] = chunk;
        while !rest.is_empty() {
            let (used, ev) = d.poll(rest);
            match ev {
                Some(FrameEvent::Frame(f)) => out.push(Ok(f.data.to_vec())),
                Some(FrameEvent::Error(e)) => out.push(Err(e)),
                Some(_) => {}
                None => {}
            }
            rest = &rest[used..];
        }
    }
    out
}

/// RFC 1055 framing of [0x01, END, 0x02, ESC] and [0x03], with a leading END.
const SLIP_STREAM: &[u8] = &[
    SLIP_END, 0x01, 0xDB, 0xDC, 0x02, 0xDB, 0xDD, SLIP_END, 0x03, SLIP_END,
];

#[test]
fn slip_chunk_invariance() {
    let whole = slip_events::<8>(&[SLIP_STREAM]);
    assert_eq!(
        whole,
        [Ok(vec![0x01, SLIP_END, 0x02, SLIP_ESC]), Ok(vec![0x03])]
    );
    for split in 0..=SLIP_STREAM.len() {
        let (a, b) = SLIP_STREAM.split_at(split);
        assert_eq!(slip_events::<8>(&[a, b]), whole, "split at {split}");
    }
}

#[test]
fn slip_errors_then_recovery() {
    let input: &[u8] = &[0x01, SLIP_ESC, SLIP_END, 1, 2, 3, 4, 5, SLIP_END, 0x09, SLIP_END];
    assert_eq!(
        slip_events::<4>(&[input]),
        [
            Err(FrameError::AbortedEscape),
            Err(FrameError::Overflow { discarded: 1 }),
            Ok(vec![0x09]),
        ]
    );
}

#[cfg(feature = "cobs")]
mod cobs_tests {
    use super::Event;
    use embedded_sec_serial_records::{CobsDecoder, FrameError, FrameEvent};

    fn cobs_events<const N: usize>(chunks: &[&[u8]]) -> Vec<Event> {
        let mut d = CobsDecoder::<N>::new().unwrap();
        let mut out = Vec::new();
        for chunk in chunks {
            let mut rest: &[u8] = chunk;
            while !rest.is_empty() {
                let (used, ev) = d.poll(rest);
                match ev {
                    Some(FrameEvent::Frame(f)) => out.push(Ok(f.data.to_vec())),
                    Some(FrameEvent::Error(e)) => out.push(Err(e)),
                    Some(_) => {}
                    None => {}
                }
                rest = &rest[used..];
            }
        }
        out
    }

    /// [11 22 00 33] -> 03 11 22 02 33 00 (hand-derived), then an invalid frame, then [AA].
    const COBS_STREAM: &[u8] = &[0x03, 0x11, 0x22, 0x02, 0x33, 0x00, 0x04, 0x01, 0x00, 0x02, 0xAA, 0x00];

    #[test]
    fn cobs_chunk_invariance() {
        let whole = cobs_events::<8>(&[COBS_STREAM]);
        assert_eq!(
            whole,
            [
                Ok(vec![0x11, 0x22, 0x00, 0x33]),
                Err(FrameError::CobsInvalid),
                Ok(vec![0xAA]),
            ]
        );
        for split in 0..=COBS_STREAM.len() {
            let (a, b) = COBS_STREAM.split_at(split);
            assert_eq!(cobs_events::<8>(&[a, b]), whole, "split at {split}");
        }
    }
}
