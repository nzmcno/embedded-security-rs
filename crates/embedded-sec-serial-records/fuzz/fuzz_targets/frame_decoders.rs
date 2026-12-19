#![no_main]
//! Feeds the same bytes to the SLIP and COBS decoders in data-dependent chunks. Asserts no
//! panic, bounded frames and forward progress.

use embedded_sec_serial_records::{CobsDecoder, FrameEvent, SlipDecoder};
use libfuzzer_sys::fuzz_target;

const N: usize = 32;

fuzz_target!(|data: &[u8]| {
    let mut slip = SlipDecoder::<N>::new_unsynced().expect("N > 0");
    let mut cobs = CobsDecoder::<N>::new().expect("N > 0");
    for chunk in data.chunks(5) {
        let mut rest = chunk;
        while !rest.is_empty() {
            let (used, ev) = slip.poll(rest);
            assert!(used > 0 || ev.is_some());
            if let Some(FrameEvent::Frame(f)) = ev {
                assert!(f.data.len() <= N);
            }
            rest = &rest[used..];
        }
        let mut rest = chunk;
        while !rest.is_empty() {
            let (used, ev) = cobs.poll(rest);
            assert!(used > 0 || ev.is_some());
            if let Some(FrameEvent::Frame(f)) = ev {
                assert!(f.data.len() <= N);
            }
            rest = &rest[used..];
        }
    }
    assert!(slip.stats().bytes as usize <= data.len());
    assert!(cobs.stats().bytes as usize <= data.len());
});
