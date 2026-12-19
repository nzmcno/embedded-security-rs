//! Malformed and boundary inputs. Every case must return a typed error,
//! never panic, and stop the slice reader.

mod common;

use common::*;
use embedded_sec_pcapng_stream::{
    Block, Endianness, Error, Limits, SliceReader, BLOCK_TYPE_EPB, BLOCK_TYPE_SHB, OPT_COMMENT,
};

const LE: Endianness = Endianness::Little;

/// Runs the reader to completion and returns the first error (if any) and
/// the number of blocks read successfully before it.
fn first_error<const N: usize>(input: &[u8], limits: Limits) -> (usize, Option<Error>) {
    let mut ok = 0;
    let mut reader = SliceReader::<N>::with_limits(input, limits);
    while let Some(item) = reader.next() {
        match item {
            Ok(_) => ok += 1,
            Err(e) => {
                // Fused: nothing after the first error.
                assert!(reader.next().is_none());
                return (ok, Some(e));
            }
        }
    }
    (ok, None)
}

fn err(input: &[u8]) -> (usize, Option<Error>) {
    first_error::<4>(input, Limits::DEFAULT)
}

fn base() -> Vec<u8> {
    cat(&[shb(LE), idb(LE, 1, 0, &[])])
}

#[test]
fn empty_input_yields_nothing() {
    assert_eq!(err(&[]), (0, None));
}

#[test]
fn first_block_must_be_shb() {
    let input = idb(LE, 1, 0, &[]);
    assert_eq!(err(&input), (0, Some(Error::MissingSectionHeader)));
}

#[test]
fn bad_byte_order_magic() {
    let mut input = shb(LE);
    input[8] = 0x00;
    assert_eq!(err(&input), (0, Some(Error::BadByteOrderMagic)));
}

#[test]
fn unsupported_versions() {
    let input = shb_with(LE, 2, 0, u64::MAX, &[]);
    assert_eq!(err(&input), (0, Some(Error::UnsupportedVersion { major: 2, minor: 0 })));
    let input = shb_with(LE, 1, 1, u64::MAX, &[]);
    assert_eq!(err(&input), (0, Some(Error::UnsupportedVersion { major: 1, minor: 1 })));
    let input = shb_with(LE, 1, 2, u64::MAX, &[]);
    assert_eq!(err(&input), (1, None));
}

#[test]
fn invalid_section_lengths() {
    // -2 as two's complement.
    let input = shb_with(LE, 1, 0, u64::MAX - 1, &[]);
    assert_eq!(err(&input), (0, Some(Error::InvalidSectionLength)));
    let input = shb_with(LE, 1, 0, 6, &[]);
    assert_eq!(err(&input), (0, Some(Error::InvalidSectionLength)));
    let input = shb_with(LE, 1, 0, 8, &[]);
    assert_eq!(err(&input), (1, None));
}

#[test]
fn shb_shorter_than_fixed_fields() {
    // Type, length 24, magic, version, 8 octets instead of 12 + trailer.
    let mut input = Vec::new();
    input.extend_from_slice(&u32b(LE, BLOCK_TYPE_SHB));
    input.extend_from_slice(&u32b(LE, 24));
    input.extend_from_slice(&u32b(LE, 0x1A2B_3C4D));
    input.extend_from_slice(&[1, 0, 0, 0]);
    input.extend_from_slice(&[0xFF; 4]);
    input.extend_from_slice(&u32b(LE, 24));
    assert_eq!(err(&input), (0, Some(Error::BlockTooShort { block_type: BLOCK_TYPE_SHB, total_len: 24 })));
}

#[test]
fn bad_trailing_length() {
    let mut input = base();
    let last = input.len() - 4;
    input[last] = input[last].wrapping_add(4);
    assert_eq!(
        err(&input),
        (1, Some(Error::TrailingLengthMismatch { leading: 20, trailing: 24 }))
    );
}

#[test]
fn length_not_multiple_of_four() {
    let mut input = base();
    // IDB starts at 28; set its length to 21.
    input[32..36].copy_from_slice(&u32b(LE, 21));
    assert_eq!(err(&input), (1, Some(Error::UnalignedBlockLength(21))));
}

#[test]
fn length_below_minimum() {
    for bad in [0u32, 4, 8] {
        let mut input = base();
        input[32..36].copy_from_slice(&u32b(LE, bad));
        assert_eq!(err(&input), (1, Some(Error::BlockTooShort { block_type: 1, total_len: bad })));
    }
}

#[test]
fn minimal_twelve_octet_unknown_block_is_valid() {
    let input = cat(&[base(), block(LE, 0x1234_5678, &[])]);
    let mut r = SliceReader::<4>::new(&input);
    let last = r.by_ref().last().unwrap().unwrap();
    match last {
        Block::Unknown(u) => {
            assert_eq!(u.block_type, 0x1234_5678);
            assert_eq!(u.total_len, 12);
            assert!(u.body.is_empty());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn absurd_length_is_rejected_before_buffering() {
    let mut input = base();
    input[32..36].copy_from_slice(&u32b(LE, 0xFFFF_FFF0));
    assert_eq!(err(&input), (1, Some(Error::BlockTooLarge(0xFFFF_FFF0))));
}

#[test]
fn max_block_len_boundaries() {
    // EPB with 4 data octets = 36 octets.
    let input = cat(&[base(), epb(LE, 0, 0, 4, &[1, 2, 3, 4], &[])]);
    assert_eq!(first_error::<4>(&input, Limits::DEFAULT.with_max_block_len(36)), (3, None));
    assert_eq!(
        first_error::<4>(&input, Limits::DEFAULT.with_max_block_len(35)),
        (2, Some(Error::BlockTooLarge(36)))
    );
    // Below the SHB size nothing parses.
    assert_eq!(
        first_error::<4>(&input, Limits::DEFAULT.with_max_block_len(27)),
        (0, Some(Error::BlockTooLarge(28)))
    );
}

#[test]
fn truncated_input_reports_truncated_with_position() {
    let full = cat(&[base(), epb(LE, 0, 0, 4, &[1, 2, 3, 4], &[])]);
    let start_of_epb = 28 + 20;
    for cut in [start_of_epb + 1, start_of_epb + 7, start_of_epb + 8, full.len() - 1] {
        let mut r = SliceReader::<4>::new(&full[..cut]);
        assert!(r.next().unwrap().is_ok());
        assert!(r.next().unwrap().is_ok());
        assert_eq!(r.next(), Some(Err(Error::Truncated)));
        assert_eq!(r.position(), start_of_epb);
        assert_eq!(r.next(), None);
    }
    // Truncated inside the very first SHB.
    assert_eq!(err(&full[..5]), (0, Some(Error::Truncated)));
    assert_eq!(err(&full[..10]), (0, Some(Error::Truncated)));
}

#[test]
fn epb_referencing_undefined_interface() {
    let input = cat(&[base(), epb(LE, 1, 0, 1, &[1], &[])]);
    assert_eq!(err(&input), (2, Some(Error::UnknownInterface(1))));
    let input = cat(&[shb(LE), epb(LE, 0, 0, 1, &[1], &[])]);
    assert_eq!(err(&input), (1, Some(Error::UnknownInterface(0))));
    let input = cat(&[base(), epb(LE, u32::MAX, 0, 1, &[1], &[])]);
    assert_eq!(err(&input), (2, Some(Error::UnknownInterface(u32::MAX))));
}

#[test]
fn isb_and_spb_require_interfaces() {
    let input = cat(&[shb(LE), isb(LE, 0, 0, &[])]);
    assert_eq!(err(&input), (1, Some(Error::UnknownInterface(0))));
    let input = cat(&[shb(LE), spb(LE, 1, &[1])]);
    assert_eq!(err(&input), (1, Some(Error::UnknownInterface(0))));
}

#[test]
fn epb_captured_length_beyond_block() {
    // Build a valid EPB, then raise its captured length.
    let mut input = cat(&[base(), epb(LE, 0, 0, 4, &[1, 2, 3, 4], &[])]);
    let cap_off = 48 + 8 + 12;
    input[cap_off..cap_off + 4].copy_from_slice(&u32b(LE, 5));
    assert_eq!(
        err(&input),
        (2, Some(Error::PayloadExceedsBlock { block_type: BLOCK_TYPE_EPB, len: 5 }))
    );
    input[cap_off..cap_off + 4].copy_from_slice(&u32b(LE, u32::MAX));
    assert_eq!(
        err(&input),
        (2, Some(Error::PayloadExceedsBlock { block_type: BLOCK_TYPE_EPB, len: u32::MAX }))
    );
}

#[test]
fn epb_shorter_than_fixed_fields() {
    let input = cat(&[base(), block(LE, BLOCK_TYPE_EPB, &[0; 16])]);
    assert_eq!(
        err(&input),
        (2, Some(Error::BlockTooShort { block_type: BLOCK_TYPE_EPB, total_len: 28 }))
    );
}

#[test]
fn interface_table_capacity() {
    let input = cat(&[shb(LE), idb(LE, 1, 0, &[]), idb(LE, 1, 0, &[])]);
    assert_eq!(first_error::<1>(&input, Limits::DEFAULT), (2, Some(Error::InterfaceTableFull)));
    assert_eq!(first_error::<2>(&input, Limits::DEFAULT), (3, None));
}

#[test]
fn option_errors() {
    // Too many options.
    let opts = cat(&[opt(LE, OPT_COMMENT, b"a"), opt(LE, OPT_COMMENT, b"b"), end_of_opt()]);
    let input = cat(&[shb(LE), idb(LE, 1, 0, &opts)]);
    assert_eq!(first_error::<2>(&input, Limits::DEFAULT.with_max_options(2)), (2, None));
    assert_eq!(
        first_error::<2>(&input, Limits::DEFAULT.with_max_options(1)),
        (1, Some(Error::TooManyOptions))
    );

    // Option value runs past the block: comment claims 64 octets.
    let mut bad = Vec::new();
    bad.extend_from_slice(&u16b(LE, OPT_COMMENT));
    bad.extend_from_slice(&u16b(LE, 64));
    bad.extend_from_slice(b"abcd");
    let input = cat(&[shb(LE), idb(LE, 1, 0, &bad)]);
    assert_eq!(err(&input), (1, Some(Error::TruncatedOption)));

    // Data after opt_endofopt.
    let opts = cat(&[end_of_opt(), opt(LE, OPT_COMMENT, b"x")]);
    let input = cat(&[shb(LE), idb(LE, 1, 0, &opts)]);
    assert_eq!(err(&input), (1, Some(Error::DataAfterEndOfOptions)));

    // Option errors in an EPB trailer: code 0x0909 claims 0x0909 octets.
    let input = cat(&[base(), epb(LE, 0, 0, 1, &[1], &[9, 9, 9, 9])]);
    assert_eq!(err(&input), (2, Some(Error::TruncatedOption)));
}

#[test]
fn nrb_errors() {
    // No nrb_record_end: body holds one record only.
    let input = cat(&[shb(LE), block(LE, 4, &opt(LE, 1, b"\x7f\x00\x00\x01a\0"))]);
    assert_eq!(err(&input), (1, Some(Error::MissingRecordEnd)));
    // Record limit.
    let records = cat(&[opt(LE, 0x50, &[]), opt(LE, 0x51, &[])]);
    let input = cat(&[shb(LE), nrb(LE, &records, &[])]);
    assert_eq!(first_error::<1>(&input, Limits::DEFAULT.with_max_name_records(2)), (2, None));
    assert_eq!(
        first_error::<1>(&input, Limits::DEFAULT.with_max_name_records(1)),
        (1, Some(Error::TooManyRecords))
    );
}

#[test]
fn dsb_secrets_length_beyond_block() {
    let mut input = cat(&[shb(LE), dsb(LE, 0x5353_484B, b"abcd")]);
    // secrets length field at SHB(28) + header(8) + type(4).
    input[40..44].copy_from_slice(&u32b(LE, 8));
    assert_eq!(err(&input), (1, Some(Error::PayloadExceedsBlock { block_type: 0x0A, len: 8 })));
}

#[test]
fn trailing_garbage_shorter_than_header() {
    let mut input = base();
    input.extend_from_slice(&[0xAB, 0xCD, 0xEF]);
    assert_eq!(err(&input), (2, Some(Error::Truncated)));
}

#[test]
fn wrong_byte_order_lengths_are_detected() {
    // A big-endian IDB inside a little-endian section.
    let input = cat(&[shb(LE), idb(Endianness::Big, 1, 0, &[])]);
    let (ok, e) = err(&input);
    assert_eq!(ok, 1);
    assert!(e.is_some());
}

#[test]
fn unknown_blocks_do_not_stop_parsing() {
    let input = cat(&[
        base(),
        block(LE, 0x0000_0007, &[1; 8]),
        block(LE, 0xFFFF_FFFF, &[2; 4]),
        epb(LE, 0, 0, 1, &[3], &[]),
    ]);
    let blocks: Vec<_> = SliceReader::<2>::new(&input).collect::<Result<_, _>>().unwrap();
    assert_eq!(blocks.len(), 5);
    assert!(matches!(blocks[2], Block::Unknown(u) if u.block_type == 7 && u.total_len == 20));
    assert!(matches!(blocks[3], Block::Unknown(u) if u.block_type == 0xFFFF_FFFF));
    assert!(matches!(blocks[4], Block::EnhancedPacket(_)));
}
