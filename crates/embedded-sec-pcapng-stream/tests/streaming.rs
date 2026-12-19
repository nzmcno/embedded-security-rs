//! Incremental `StreamParser` with a fixed caller-managed buffer.

mod common;

use common::*;
use embedded_sec_pcapng_stream::{
    Block, BlockType, Endianness, Error, Parsed, SliceReader, StreamParser, OPT_COMMENT,
};

/// Feeds `input` in chunks of `chunk` octets into a fixed 256-octet buffer,
/// compacting after each block. Returns the block types seen, checking each
/// block equals the slice reader's block at the same index.
fn feed(input: &[u8], chunk: usize) -> Result<Vec<BlockType>, Error> {
    let expected: Vec<Block<'_>> = SliceReader::<4>::new(input).collect::<Result<_, _>>()?;
    let mut parser = StreamParser::<4>::new();
    let mut buf = [0u8; 256];
    let mut filled = 0usize;
    let mut fed = 0usize;
    let mut seen = Vec::new();
    loop {
        // Parse first; the borrow of `buf` ends with this statement.
        let step = match parser.parse_next(&buf[..filled])? {
            Parsed::Block { block, consumed } => {
                assert_eq!(block, expected[seen.len()]);
                seen.push(block.block_type());
                Some(consumed)
            }
            Parsed::NeedMore(min) => {
                assert!(min > filled, "NeedMore must ask for more than is buffered");
                assert!(min <= buf.len(), "test blocks fit the buffer");
                None
            }
        };
        match step {
            Some(consumed) => {
                buf.copy_within(consumed..filled, 0);
                filled -= consumed;
            }
            None => {
                if fed == input.len() {
                    assert_eq!(filled, 0, "input ended mid-block");
                    return Ok(seen);
                }
                let n = chunk.min(input.len() - fed).min(buf.len() - filled);
                buf[filled..filled + n].copy_from_slice(&input[fed..fed + n]);
                filled += n;
                fed += n;
            }
        }
    }
}

fn sample(e: Endianness) -> Vec<u8> {
    cat(&[
        shb_with(e, 1, 0, u64::MAX, &cat(&[opt(e, OPT_COMMENT, b"stream test"), end_of_opt()])),
        idb(e, 1, 0, &cat(&[opt(e, 9, &[9]), end_of_opt()])),
        epb(e, 0, 42, 7, &[1, 2, 3, 4, 5, 6, 7], &[]),
        block(e, 0x8000_0042, &[0; 12]),
        epb(e, 0, 43, 0, &[], &[]),
        isb(e, 0, 44, &[]),
    ])
}

#[test]
fn byte_at_a_time_matches_slice_reader() {
    for e in [Endianness::Little, Endianness::Big] {
        let input = sample(e);
        let types = feed(&input, 1).unwrap();
        assert_eq!(
            types,
            [
                BlockType::SectionHeader,
                BlockType::InterfaceDescription,
                BlockType::EnhancedPacket,
                BlockType::Other(0x8000_0042),
                BlockType::EnhancedPacket,
                BlockType::InterfaceStatistics,
            ]
        );
    }
}

#[test]
fn various_chunk_sizes() {
    let input = sample(Endianness::Little);
    for chunk in [2, 3, 5, 7, 8, 12, 64, 255] {
        assert_eq!(feed(&input, chunk).unwrap().len(), 6, "chunk {chunk}");
    }
}

#[test]
fn need_more_reports_total_block_length() {
    let e = Endianness::Little;
    let input = cat(&[shb(e), idb(e, 1, 0, &[]), epb(e, 0, 0, 5, &[1, 2, 3, 4, 5], &[])]);
    let mut p = StreamParser::<1>::new();
    let mut rest: &[u8] = &input;
    for expected_len in [28usize, 20, 40] {
        // Header (and SHB magic) present, body missing: asks for the whole block.
        assert_eq!(p.parse_next(&rest[..12]), Ok(Parsed::NeedMore(expected_len)));
        assert_eq!(p.parse_next(&rest[..expected_len - 1]), Ok(Parsed::NeedMore(expected_len)));
        match p.parse_next(rest) {
            Ok(Parsed::Block { consumed, .. }) => {
                assert_eq!(consumed, expected_len);
                rest = &rest[consumed..];
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(rest.is_empty());
    assert_eq!(p.parse_next(rest), Ok(Parsed::NeedMore(8)));
}

#[test]
fn buffer_holding_several_blocks_returns_first_only() {
    let e = Endianness::Big;
    let input = cat(&[shb(e), idb(e, 1, 0, &[])]);
    let mut p = StreamParser::<1>::new();
    match p.parse_next(&input) {
        Ok(Parsed::Block { block: Block::SectionHeader(_), consumed: 28 }) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(p.interface_count(), 0);
    match p.parse_next(&input[28..]) {
        Ok(Parsed::Block { block: Block::InterfaceDescription(_), consumed: 20 }) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(p.interface_count(), 1);
    assert_eq!(p.interface(0).map(|i| i.link_type), Some(1));
    assert_eq!(p.interface(1), None);
}

#[test]
fn errors_are_repeatable_and_do_not_mutate_state() {
    let e = Endianness::Little;
    let good = cat(&[shb(e), idb(e, 1, 0, &[])]);
    let mut p = StreamParser::<1>::new();
    let mut off = 0;
    for _ in 0..2 {
        if let Ok(Parsed::Block { consumed, .. }) = p.parse_next(&good[off..]) {
            off += consumed;
        }
    }
    assert_eq!(p.interface_count(), 1);
    // A second IDB overflows the table; state must be unchanged afterwards.
    let second = idb(e, 1, 0, &[]);
    assert_eq!(p.parse_next(&second), Err(Error::InterfaceTableFull));
    assert_eq!(p.parse_next(&second), Err(Error::InterfaceTableFull));
    assert_eq!(p.interface_count(), 1);
    assert_eq!(p.endianness(), Some(Endianness::Little));
}
