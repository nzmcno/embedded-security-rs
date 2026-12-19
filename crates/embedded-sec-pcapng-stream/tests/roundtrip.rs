//! Writer -> reader round trips and full-format reading (both byte orders).

mod common;

use common::*;
use embedded_sec_pcapng_stream::{
    writer, Block, BlockType, Endianness, Error, NameRecordType, SecretsType, SectionLength, SliceReader,
    TsResolution, IF_TSRESOL, OPT_COMMENT,
};

fn write_capture(buf: &mut [u8], resol: Option<TsResolution>, packets: &[(u64, &[u8])]) -> usize {
    let mut n = writer::write_section_header(buf).unwrap();
    n += writer::write_interface_description(&mut buf[n..], 1, 65_535, resol).unwrap();
    for (ts, data) in packets {
        let orig = u32::try_from(data.len()).unwrap() + 10;
        n += writer::write_enhanced_packet(&mut buf[n..], 0, *ts, orig, data).unwrap();
    }
    n
}

#[test]
fn round_trip_nanosecond_capture() {
    let p0: &[u8] = &[];
    let p1: &[u8] = &[0x02];
    let p3: &[u8] = &[0x02, 0x00, 0x00];
    let p4: &[u8] = &[0x02, 0x00, 0x00, 0x00];
    let p5: &[u8] = &[0x02, 0x00, 0x00, 0x00, 0x00];
    let packets = [(1_000_000_123u64, p0), (2, p1), (u64::from(u32::MAX) + 7, p3), (4, p4), (5, p5)];
    let mut buf = [0u8; 512];
    let n = write_capture(&mut buf, Some(TsResolution::NANOSECONDS), &packets);

    let mut r = SliceReader::<4>::new(&buf[..n]);
    match r.next() {
        Some(Ok(Block::SectionHeader(shb))) => {
            assert_eq!(shb.endianness, Endianness::Little);
            assert_eq!((shb.major_version, shb.minor_version), (1, 0));
            assert_eq!(shb.section_length, SectionLength::Unspecified);
            assert!(shb.options.is_empty());
        }
        other => panic!("expected SHB, got {other:?}"),
    }
    match r.next() {
        Some(Ok(Block::InterfaceDescription(idb))) => {
            assert_eq!(idb.interface_id, 0);
            assert_eq!(idb.info.link_type, 1);
            assert_eq!(idb.info.snap_len, 65_535);
            assert_eq!(idb.info.ts_resolution, TsResolution::NANOSECONDS);
            assert_eq!(idb.info.ts_offset_s, 0);
            assert_eq!(idb.options.len(), 1);
            assert_eq!(idb.options.first(IF_TSRESOL), Some(&[9u8][..]));
        }
        other => panic!("expected IDB, got {other:?}"),
    }
    for (ts, data) in packets {
        match r.next() {
            Some(Ok(Block::EnhancedPacket(epb))) => {
                assert_eq!(epb.interface_id, 0);
                assert_eq!(epb.timestamp, ts);
                assert_eq!(epb.timestamp_ns(), Ok(ts));
                assert_eq!(epb.data, data);
                assert_eq!(epb.captured_len as usize, data.len());
                assert_eq!(epb.original_len as usize, data.len() + 10);
                assert!(epb.is_truncated());
                assert!(epb.options.is_empty());
                assert_eq!(epb.flags(), None);
            }
            other => panic!("expected EPB, got {other:?}"),
        }
    }
    assert!(r.next().is_none());
    assert_eq!(r.position(), n);
    assert!(r.remaining().is_empty());
}

#[test]
fn round_trip_default_microseconds() {
    let data: &[u8] = &[1, 2, 3];
    let mut buf = [0u8; 128];
    let n = write_capture(&mut buf, None, &[(7, data)]);
    let blocks: Vec<_> = SliceReader::<1>::new(&buf[..n]).collect::<Result<_, _>>().unwrap();
    assert_eq!(blocks.len(), 3);
    let Block::InterfaceDescription(idb) = blocks[1] else { panic!("IDB expected") };
    assert_eq!(idb.info.ts_resolution, TsResolution::MICROSECONDS);
    assert!(idb.options.is_empty());
    let Block::EnhancedPacket(epb) = blocks[2] else { panic!("EPB expected") };
    assert_eq!(epb.timestamp_ns(), Ok(7_000));
}

#[test]
fn round_trip_binary_resolution() {
    let data: &[u8] = &[9; 8];
    let mut buf = [0u8; 128];
    let n = write_capture(&mut buf, Some(TsResolution::BinaryExponent(10)), &[(2048, data)]);
    let mut r = SliceReader::<1>::new(&buf[..n]);
    assert!(matches!(r.next(), Some(Ok(Block::SectionHeader(_)))));
    match r.next() {
        Some(Ok(Block::InterfaceDescription(idb))) => {
            assert_eq!(idb.options.first(IF_TSRESOL), Some(&[0x8Au8][..]));
        }
        other => panic!("{other:?}"),
    }
    match r.next() {
        // 2048 units of 1/1024 s = 2 s.
        Some(Ok(Block::EnhancedPacket(epb))) => assert_eq!(epb.timestamp_ns(), Ok(2_000_000_000)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn two_interfaces_and_isb() {
    let e = Endianness::Little;
    let input = cat(&[
        shb(e),
        idb(e, 1, 0, &[]),
        idb(e, 105, 2_346, &cat(&[opt(e, IF_TSRESOL, &[3]), end_of_opt()])),
        epb(e, 1, 5, 4, &[0xAA; 4], &[]),
        isb(e, 1, 6, &cat(&[opt(e, 4, &u64b(e, 100)), end_of_opt()])),
    ]);
    let blocks: Vec<_> = SliceReader::<2>::new(&input).collect::<Result<_, _>>().unwrap();
    let Block::EnhancedPacket(epb) = blocks[3] else { panic!() };
    assert_eq!(epb.interface.link_type, 105);
    assert_eq!(epb.interface.snap_len, 2_346);
    // Millisecond resolution: 5 units = 5 ms.
    assert_eq!(epb.timestamp_ns(), Ok(5_000_000));
    let Block::InterfaceStatistics(stats) = blocks[4] else { panic!() };
    assert_eq!(stats.interface_id, 1);
    assert_eq!(stats.timestamp_ns(), Ok(6_000_000));
    assert_eq!(stats.options.first(4), Some(&u64b(e, 100)[..]));
}

/// Builds a section with every supported block type in the given byte order.
fn full_section(e: Endianness) -> Vec<u8> {
    let records = cat(&[
        // 192.0.2.1 (RFC 5737 documentation range) -> "gw.test"
        opt(e, 1, b"\xC0\x00\x02\x01gw.test\0"),
        // Locally administered EUI-48 02:00:00:00:00:01 -> "dut"
        opt(e, 3, b"\x02\x00\x00\x00\x00\x01dut\0"),
        // Unknown record type preserved.
        opt(e, 0x0099, &[1, 2]),
    ]);
    cat(&[
        shb_with(e, 1, 2, 0, &cat(&[opt(e, OPT_COMMENT, b"synthetic"), end_of_opt()])),
        idb(e, 1, 64, &cat(&[opt(e, IF_TSRESOL, &[9]), opt(e, 14, &u64b(e, 2)), end_of_opt()])),
        epb(
            e,
            0,
            (1u64 << 32) | 5,
            80,
            &[0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00],
            &cat(&[opt(e, 2, &u32b(e, 0x0000_0001)), opt(e, 0x8123, b"local"), end_of_opt()]),
        ),
        spb(e, 100, &[0xEE; 64]),
        nrb(e, &records, &cat(&[opt(e, 2, b"ns.test"), end_of_opt()])),
        isb(e, 0, 9, &[]),
        dsb(e, 0x544C_534B, b"CLIENT_RANDOM synthetic"),
        block(e, 0x0000_0BAD, &cat(&[u32b(e, 32_473).to_vec(), b"custom".to_vec()])),
        block(e, 0x8000_0001, &[1, 2, 3, 4]),
        block(e, 2, &[0; 20]),
    ])
}

fn check_full_section(e: Endianness) {
    let input = full_section(e);
    let blocks: Vec<_> = SliceReader::<2>::new(&input).collect::<Result<_, _>>().unwrap();
    assert_eq!(blocks.len(), 10);

    let Block::SectionHeader(shb) = blocks[0] else { panic!() };
    assert_eq!(shb.endianness, e);
    assert_eq!(shb.minor_version, 2);
    assert_eq!(shb.section_length, SectionLength::Bytes(0));
    assert_eq!(shb.options.first(OPT_COMMENT), Some(&b"synthetic"[..]));

    let Block::InterfaceDescription(idb) = blocks[1] else { panic!() };
    assert_eq!(idb.info.ts_offset_s, 2);
    assert_eq!(idb.options.len(), 2);

    let Block::EnhancedPacket(epb) = blocks[2] else { panic!() };
    assert_eq!(epb.timestamp, (1u64 << 32) | 5);
    // (2^32 + 5) ns + 2 s offset.
    assert_eq!(epb.timestamp_ns(), Ok(4_294_967_301 + 2_000_000_000));
    assert_eq!(epb.data.len(), 14);
    assert_eq!(epb.flags(), Some(1));
    let codes: Vec<u16> = epb.options.iter().map(|o| o.code).collect();
    assert_eq!(codes, [2, 0x8123]);

    let Block::SimplePacket(spb) = blocks[3] else { panic!() };
    // min(original 100, snaplen 64)
    assert_eq!(spb.data.len(), 64);
    assert_eq!(spb.original_len, 100);

    let Block::NameResolution(nrb) = blocks[4] else { panic!() };
    assert_eq!(nrb.records.len(), 3);
    let recs: Vec<_> = nrb.records.iter().collect();
    assert_eq!(recs[0].record_type(), NameRecordType::Ipv4);
    assert_eq!(recs[0].names().collect::<Vec<_>>(), [&b"gw.test"[..]]);
    assert_eq!(recs[1].record_type(), NameRecordType::Eui48);
    assert_eq!(recs[1].address(), Some(&[0x02, 0, 0, 0, 0, 1][..]));
    assert_eq!(recs[2].record_type(), NameRecordType::Unknown(0x0099));
    assert_eq!(nrb.options.first(2), Some(&b"ns.test"[..]));

    let Block::InterfaceStatistics(isb) = blocks[5] else { panic!() };
    assert_eq!(isb.timestamp, 9);

    let Block::DecryptionSecrets(dsb) = blocks[6] else { panic!() };
    assert_eq!(dsb.secrets_type, SecretsType::TlsKeyLog);
    assert_eq!(dsb.secrets_len, 23);
    assert_eq!(dsb.total_len, 12 + 8 + 24);
    let dbg = format!("{:?}", blocks[6]);
    assert!(!dbg.contains("CLIENT"));

    let Block::Unknown(custom) = blocks[7] else { panic!() };
    assert!(custom.is_custom());
    assert_eq!(blocks[7].block_type(), BlockType::CustomCopy);
    assert_eq!(custom.total_len, 12 + 12);

    let Block::Unknown(local) = blocks[8] else { panic!() };
    assert_eq!(local.block_type, 0x8000_0001);
    assert!(blocks[8].block_type().is_local_use());
    assert_eq!(local.body, &[1, 2, 3, 4]);

    assert_eq!(blocks[9].block_type(), BlockType::Packet);
}

#[test]
fn full_section_little_endian() {
    check_full_section(Endianness::Little);
}

#[test]
fn full_section_big_endian() {
    check_full_section(Endianness::Big);
}

#[test]
fn big_endian_shb_known_answer() {
    // Hand-derived big-endian SHB (draft 4.1).
    let expected: [u8; 28] = [
        0x0A, 0x0D, 0x0D, 0x0A, 0x00, 0x00, 0x00, 0x1C, 0x1A, 0x2B, 0x3C, 0x4D, 0x00, 0x01, 0x00, 0x00, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x1C,
    ];
    assert_eq!(shb(Endianness::Big), expected);
    let mut r = SliceReader::<1>::new(&expected);
    assert!(matches!(r.next(), Some(Ok(Block::SectionHeader(s))) if s.endianness == Endianness::Big));
}

#[test]
fn new_section_resets_interfaces_and_may_switch_byte_order() {
    let input = cat(&[
        shb(Endianness::Big),
        idb(Endianness::Big, 1, 0, &[]),
        epb(Endianness::Big, 0, 1, 1, &[7], &[]),
        shb(Endianness::Little),
        epb(Endianness::Little, 0, 1, 1, &[7], &[]),
    ]);
    let mut r = SliceReader::<2>::new(&input);
    for _ in 0..3 {
        assert!(r.next().unwrap().is_ok());
    }
    assert!(matches!(r.next(), Some(Ok(Block::SectionHeader(s))) if s.endianness == Endianness::Little));
    assert_eq!(r.parser().interface_count(), 0);
    assert_eq!(r.next(), Some(Err(Error::UnknownInterface(0))));
    assert_eq!(r.next(), None);
}

#[test]
fn debug_output_is_redacted() {
    let e = Endianness::Little;
    let input = cat(&[shb(e), idb(e, 1, 0, &[]), epb(e, 0, 1, 6, b"SECRET", &[])]);
    for block in SliceReader::<1>::new(&input) {
        let s = format!("{:?}", block.unwrap());
        assert!(!s.contains("SECRET"));
        assert!(!s.contains("83, 69")); // 'S', 'E' as decimal octets
    }
}
