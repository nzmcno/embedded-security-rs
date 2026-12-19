//! Fuzz target: arbitrary bytes through the slice reader and the
//! incremental parser. Asserts "no panic" plus cheap invariants.
#![no_main]

use embedded_sec_pcapng_stream::{Block, Limits, Parsed, SliceReader, StreamParser};
use libfuzzer_sys::fuzz_target;

fn touch(block: &Block<'_>) {
    match block {
        Block::EnhancedPacket(p) => {
            assert_eq!(p.data.len(), p.captured_len as usize);
            let _ = p.timestamp_ns();
            let _ = p.flags();
            let _ = p.options.iter().count();
        }
        Block::NameResolution(n) => {
            for r in n.records.iter() {
                let _ = r.address();
                let _ = r.names().count();
            }
        }
        Block::InterfaceStatistics(s) => {
            let _ = s.timestamp_ns();
        }
        Block::Unknown(u) => assert_eq!(u.body.len() + 12, u.total_len as usize),
        _ => {}
    }
}

fuzz_target!(|data: &[u8]| {
    // Slice reader with small limits to reach limit paths quickly.
    let limits = Limits::DEFAULT.with_max_block_len(4096).with_max_options(8).with_max_name_records(8);
    for item in SliceReader::<4>::with_limits(data, limits) {
        match item {
            Ok(b) => touch(&b),
            Err(_) => break,
        }
    }

    // Incremental parser over a growing window (chunk size from first octet).
    let chunk = usize::from(data.first().copied().unwrap_or(1)).max(1);
    let mut parser = StreamParser::<2>::new();
    let (mut start, mut end) = (0usize, 0usize);
    loop {
        match parser.parse_next(&data[start..end]) {
            Ok(Parsed::Block { block, consumed }) => {
                touch(&block);
                assert!(consumed >= 12 && consumed <= end - start);
                start += consumed;
            }
            Ok(Parsed::NeedMore(min)) => {
                assert!(min > end - start);
                if end == data.len() {
                    break;
                }
                end = (end + chunk).min(data.len());
            }
            Err(_) => break,
        }
    }
});
