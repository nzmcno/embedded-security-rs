//! Property tests: never panic on arbitrary input; writer/reader round trip.

mod common;

use common::*;
use embedded_sec_pcapng_stream::{
    writer, Block, Endianness, Limits, Parsed, SliceReader, StreamParser, TsResolution,
};
use proptest::prelude::*;

/// Touches every accessor of a block so lazy iterators are exercised too.
fn exercise(block: &Block<'_>) {
    let _ = format!("{block:?}");
    let _ = block.block_type();
    match block {
        Block::SectionHeader(s) => {
            for o in s.options.iter() {
                let _ = o.value.len();
            }
        }
        Block::InterfaceDescription(i) => {
            let _ = i.info.timestamp_ns(u64::MAX);
            let _ = i.options.iter().count();
        }
        Block::EnhancedPacket(p) => {
            let _ = p.timestamp_ns();
            let _ = p.flags();
            let _ = p.options.iter().count();
            assert_eq!(p.data.len(), p.captured_len as usize);
        }
        Block::SimplePacket(p) => {
            let _ = p.data.len();
        }
        Block::NameResolution(n) => {
            for r in n.records.iter() {
                let _ = r.address();
                let _ = r.names().count();
            }
            let _ = n.options.iter().count();
        }
        Block::InterfaceStatistics(s) => {
            let _ = s.timestamp_ns();
        }
        Block::DecryptionSecrets(d) => {
            let _ = d.secrets_len;
        }
        Block::Unknown(u) => {
            assert_eq!(u.body.len() + 12, u.total_len as usize);
        }
        _ => {}
    }
}

fn run_slice(input: &[u8], limits: Limits) {
    let mut reader = SliceReader::<4>::with_limits(input, limits);
    let mut count = 0usize;
    while let Some(item) = reader.next() {
        match item {
            Ok(b) => exercise(&b),
            Err(_) => break,
        }
        count += 1;
        // Every block is at least 12 octets: bounded iteration.
        assert!(count <= input.len() / 12 + 1);
    }
    assert!(reader.position() <= input.len());
}

fn run_stream(input: &[u8], chunk: usize) {
    let mut parser = StreamParser::<4>::new();
    let mut start = 0usize;
    let mut end = 0usize;
    // Grow a window over `input` instead of copying: the parser only sees
    // `input[start..end]`, as if a caller appended `chunk` octets at a time.
    for _ in 0..(input.len() * 2 + 4) {
        match parser.parse_next(&input[start..end]) {
            Ok(Parsed::Block { block, consumed }) => {
                exercise(&block);
                assert!(consumed >= 12 && consumed <= end - start);
                start += consumed;
            }
            Ok(Parsed::NeedMore(min)) => {
                assert!(min > end - start);
                if end == input.len() {
                    return;
                }
                end = (end + chunk.max(1)).min(input.len());
            }
            Err(_) => return,
        }
    }
}

fn valid_prefix(e: Endianness) -> Vec<u8> {
    cat(&[shb(e), idb(e, 1, 0, &[]), idb(e, 105, 64, &cat(&[opt(e, 9, &[0x86]), end_of_opt()]))])
}

proptest! {
    #[test]
    fn slice_reader_never_panics(input in proptest::collection::vec(any::<u8>(), 0..512)) {
        run_slice(&input, Limits::DEFAULT);
        run_slice(&input, Limits::DEFAULT.with_max_block_len(64).with_max_options(1).with_max_name_records(1));
    }

    #[test]
    fn never_panics_after_valid_prefix(
        big in any::<bool>(),
        tail in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let e = if big { Endianness::Big } else { Endianness::Little };
        let mut input = valid_prefix(e);
        input.extend_from_slice(&tail);
        run_slice(&input, Limits::DEFAULT);
        run_stream(&input, 7);
    }

    #[test]
    fn never_panics_on_mutated_valid_blocks(
        idx in any::<prop::sample::Index>(),
        val in any::<u8>(),
        data in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let e = Endianness::Little;
        let mut input = cat(&[
            valid_prefix(e),
            epb(e, 1, 5, 100, &data, &cat(&[opt(e, 2, &[1, 0, 0, 0]), end_of_opt()])),
            nrb(e, &opt(e, 1, b"\x7f\x00\x00\x01a\0"), &[]),
            dsb(e, 0x544C_534B, &data),
            // Original length = data length so the unmutated SPB is valid
            // (interface 0 has snaplen 0 = no limit, draft 4.4).
            spb(e, u32::try_from(data.len()).unwrap(), &data),
        ]);
        let i = idx.index(input.len());
        input[i] = val;
        run_slice(&input, Limits::DEFAULT);
        run_stream(&input, 3);
    }

    #[test]
    fn stream_never_panics(
        input in proptest::collection::vec(any::<u8>(), 0..512),
        chunk in 1usize..64,
    ) {
        run_stream(&input, chunk);
    }

    #[test]
    fn writer_reader_round_trip(
        link in any::<u16>(),
        snap in any::<u32>(),
        resol in any::<u8>(),
        ts in any::<u64>(),
        iface_extra in 0u32..1000,
        data in proptest::collection::vec(any::<u8>(), 0..300),
    ) {
        let mut buf = vec![0u8; 512];
        let resolution = TsResolution::from_byte(resol);
        let mut n = writer::write_section_header(&mut buf).unwrap();
        n += writer::write_interface_description(&mut buf[n..], link, snap, Some(resolution)).unwrap();
        let captured = u32::try_from(data.len()).unwrap();
        let original = captured + iface_extra;
        let written = writer::write_enhanced_packet(&mut buf[n..], 0, ts, original, &data).unwrap();
        prop_assert_eq!(Some(written), writer::enhanced_packet_len(data.len()));
        n += written;

        let blocks: Vec<_> = SliceReader::<1>::new(&buf[..n]).collect::<Result<_, _>>().unwrap();
        prop_assert_eq!(blocks.len(), 3);
        match blocks[2] {
            Block::EnhancedPacket(p) => {
                prop_assert_eq!(p.interface_id, 0);
                prop_assert_eq!(p.timestamp, ts);
                prop_assert_eq!(p.data, &data[..]);
                prop_assert_eq!(p.original_len, original);
                prop_assert_eq!(p.interface.link_type, link);
                prop_assert_eq!(p.interface.snap_len, snap);
                prop_assert_eq!(p.interface.ts_resolution, resolution);
                prop_assert_eq!(p.timestamp_ns(), resolution.to_nanos(ts));
            }
            ref other => prop_assert!(false, "unexpected block {:?}", other),
        }
    }
}
