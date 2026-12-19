//! Integration tests through the public API only.

use embedded_sec_capture_records::{
    validate_pcap, ByteSink, CaptureRecordMeta, Direction, Endianness, Error, LinkType,
    LinkTypeField, PcapHeader, PcapReader, ReadLimits, SliceSink, Timestamp, TimestampResolution,
    WriteError, PcapWriter, FILE_HEADER_LEN, RECORD_HEADER_LEN,
};
use proptest::prelude::*;

/// A synthetic Ethernet II frame: locally administered MACs 02:00:00:00:00:02
/// (dst) and 02:00:00:00:00:01 (src), EtherType 0x88B5 (IEEE 802 local
/// experimental), 4 payload bytes.
const FRAME: [u8; 18] = [
    0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // destination
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // source
    0x88, 0xB5, // EtherType: local experimental
    0xDE, 0xAD, 0xBE, 0xEF, // payload
];

#[test]
fn write_then_read_all_header_variants() {
    for endianness in [Endianness::Little, Endianness::Big] {
        for resolution in [TimestampResolution::Micro, TimestampResolution::Nano] {
            let header = PcapHeader::new(LinkType::Ethernet, 65_535)
                .unwrap()
                .with_endianness(endianness)
                .with_resolution(resolution);
            let mut buf = [0u8; 256];
            let mut w = PcapWriter::new(SliceSink::new(&mut buf), header).unwrap();
            let t1 = Timestamp::new(1_000, 123_456_789).unwrap();
            let t2 = Timestamp::new(1_001, 0).unwrap();
            w.write_packet(t1, &FRAME).unwrap();
            w.write_record(t2, &FRAME[..14], 60).unwrap();
            let file = w.sink().filled();
            assert_eq!(file.len(), FILE_HEADER_LEN + 2 * RECORD_HEADER_LEN + 18 + 14);

            let mut r = PcapReader::new(file, ReadLimits::default()).unwrap();
            assert_eq!(*r.header(), header);
            let a = r.next().unwrap().unwrap();
            assert_eq!(a.data, &FRAME[..]);
            let expected_nanos = match resolution {
                TimestampResolution::Micro => 123_456_000,
                TimestampResolution::Nano => 123_456_789,
            };
            assert_eq!(a.header.timestamp.subsec_nanos(), expected_nanos);
            let b = r.next().unwrap().unwrap();
            assert_eq!(b.header.captured_len, 14);
            assert_eq!(b.header.original_len, 60);
            assert!(r.next().is_none());
        }
    }
}

#[test]
fn hand_built_other_with_listed_value_is_canonical_after_round_trip() {
    // `Other(1)` encodes as 1 like `Ethernet`; decoding yields `Ethernet`,
    // and both compare equal by registry value.
    let header = PcapHeader::new(LinkType::Other(1), 100).unwrap();
    let parsed = PcapHeader::parse(&header.encode()).unwrap();
    assert!(matches!(parsed.link_type(), LinkType::Ethernet));
    assert_eq!(parsed.link_type(), LinkType::Other(1));
    assert_eq!(parsed, header);
    assert!(matches!(LinkType::Other(1).canonical(), LinkType::Ethernet));
}

#[test]
fn fcs_field_survives_round_trip() {
    let field = LinkTypeField::with_fcs_words(LinkType::Ethernet, 2).unwrap();
    let header = PcapHeader::new(LinkType::Ethernet, 100).unwrap().with_link_field(field);
    let parsed = PcapHeader::parse(&header.encode()).unwrap();
    assert_eq!(parsed.link_field().fcs_words(), Some(2));
    assert_eq!(parsed.link_type(), LinkType::Ethernet);
}

#[test]
fn big_endian_hand_built_file_is_read() {
    // Hand-built BE µs file, snaplen 16, LINKTYPE_BLUETOOTH_LE_LL (251 = 0xFB),
    // one record: secs 2, usec 3, caplen 2, origlen 2, data AA BB.
    let file: [u8; 24 + 16 + 2] = [
        0xA1, 0xB2, 0xC3, 0xD4, 0x00, 0x02, 0x00, 0x04, // magic, 2.4
        0, 0, 0, 0, 0, 0, 0, 0, // reserved
        0x00, 0x00, 0x00, 0x10, // snaplen 16
        0x00, 0x00, 0x00, 0xFB, // linktype 251
        0, 0, 0, 2, 0, 0, 0, 3, // ts
        0, 0, 0, 2, 0, 0, 0, 2, // lengths
        0xAA, 0xBB,
    ];
    let summary = validate_pcap(&file, ReadLimits::default()).unwrap();
    assert_eq!(summary.records, 1);
    assert_eq!(summary.header.endianness(), Endianness::Big);
    assert_eq!(summary.header.link_type(), LinkType::BluetoothLeLl);
    let rec = PcapReader::new(&file, ReadLimits::default()).unwrap().next().unwrap().unwrap();
    assert_eq!(rec.data, &[0xAA, 0xBB]);
    assert_eq!(rec.header.timestamp.subsec_micros(), 3);
}

#[test]
fn nanosecond_little_endian_magic_detected() {
    let mut file = [0u8; 24];
    file[0..4].copy_from_slice(&[0x4D, 0x3C, 0xB2, 0xA1]);
    file[4..8].copy_from_slice(&[2, 0, 4, 0]);
    file[16..20].copy_from_slice(&[1, 0, 0, 0]);
    file[20..24].copy_from_slice(&[105, 0, 0, 0]);
    let h = PcapHeader::parse(&file).unwrap();
    assert_eq!(h.resolution(), TimestampResolution::Nano);
    assert_eq!(h.link_type(), LinkType::Ieee80211);
}

#[test]
fn slice_shorter_than_header_rejected() {
    assert_eq!(PcapReader::new(&[], ReadLimits::default()).err(), Some(Error::Truncated));
}

#[test]
fn metadata_from_pcap_record() {
    let header = PcapHeader::new(LinkType::Ethernet, 10).unwrap();
    let mut buf = [0u8; 64];
    let mut w = PcapWriter::new(SliceSink::new(&mut buf), header).unwrap();
    w.write_packet(Timestamp::new(7, 0).unwrap(), &FRAME).unwrap();
    let rec = PcapReader::new(w.sink().filled(), ReadLimits::default())
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let meta = CaptureRecordMeta::from_pcap_record(&rec, header.link_type())
        .with_direction(Direction::Outbound);
    assert_eq!(meta.captured_len, 10);
    assert_eq!(meta.original_len, 18);
    assert_eq!(CaptureRecordMeta::decode(&meta.encode()), Ok(meta));
}

/// A sink that accepts a fixed number of bytes and then fails, without
/// reporting capacity: models a UART/flash driver error.
struct FailingSink {
    budget: usize,
}

impl ByteSink for FailingSink {
    type Error = &'static str;
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        if bytes.len() > self.budget {
            return Err("device error");
        }
        self.budget -= bytes.len();
        Ok(())
    }
}

#[test]
fn sink_errors_are_propagated() {
    let header = PcapHeader::new(LinkType::Raw, 100).unwrap();
    assert_eq!(
        PcapWriter::new(FailingSink { budget: 10 }, header).err(),
        Some(WriteError::Sink("device error"))
    );
    let mut w = PcapWriter::new(FailingSink { budget: 24 + 16 }, header).unwrap();
    assert_eq!(
        w.write_packet(Timestamp::ZERO, &[1]).err(),
        Some(WriteError::Sink("device error"))
    );
    // The writer did not count the failed record.
    assert_eq!(w.records_written(), 0);
}

#[test]
fn writer_through_mut_reference_sink() {
    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    {
        let header = PcapHeader::new(LinkType::Ethernet, 64).unwrap();
        let mut w = PcapWriter::new(&mut sink, header).unwrap();
        w.write_packet(Timestamp::ZERO, &[0; 4]).unwrap();
    }
    assert_eq!(sink.len(), 24 + 16 + 4);
}

proptest! {
    #[test]
    fn reader_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(reader) = PcapReader::new(&bytes, ReadLimits::new(256, 64)) {
            let mut n = 0u32;
            for item in reader {
                n += 1;
                prop_assert!(n <= 65);
                if let Ok(rec) = item {
                    prop_assert_eq!(rec.data.len() as u32, rec.header.captured_len);
                }
            }
        }
        let _ = validate_pcap(&bytes, ReadLimits::default());
        let _ = CaptureRecordMeta::decode(&bytes);
    }

    #[test]
    fn valid_header_prefix_with_random_tail_never_panics(tail in proptest::collection::vec(any::<u8>(), 0..256)) {
        let mut bytes = PcapHeader::new(LinkType::Ethernet, 64).unwrap().encode().to_vec();
        bytes.extend_from_slice(&tail);
        let _ = validate_pcap(&bytes, ReadLimits::default());
    }

    #[test]
    fn write_read_round_trip(
        packets in proptest::collection::vec(
            (any::<u32>(), 0u32..1_000_000_000, proptest::collection::vec(any::<u8>(), 0..80), 0u32..1000),
            0..8,
        ),
        snaplen in 1u32..100,
        big in any::<bool>(),
        nano in any::<bool>(),
    ) {
        let header = PcapHeader::new(LinkType::Ieee80211, snaplen)
            .unwrap()
            .with_endianness(if big { Endianness::Big } else { Endianness::Little })
            .with_resolution(if nano { TimestampResolution::Nano } else { TimestampResolution::Micro });
        let mut out = Vec::new();
        {
            let mut buf = vec![0u8; 24 + packets.len() * (16 + 100)];
            let mut w = PcapWriter::new(SliceSink::new(&mut buf), header).unwrap();
            for (secs, nanos, data, extra) in &packets {
                let ts = Timestamp::new(*secs, *nanos).unwrap();
                let orig = data.len() as u32 + extra;
                w.write_record(ts, data, orig).unwrap();
            }
            out.extend_from_slice(w.sink().filled());
        }
        let reader = PcapReader::new(&out, ReadLimits::default()).unwrap();
        let mut count = 0usize;
        for (item, (secs, nanos, data, extra)) in reader.zip(packets.iter()) {
            let rec = item.unwrap();
            let cap = data.len().min(snaplen as usize);
            prop_assert_eq!(rec.data, &data[..cap]);
            prop_assert_eq!(rec.header.original_len, data.len() as u32 + extra);
            prop_assert_eq!(rec.header.timestamp.secs(), *secs);
            let expect_nanos = if nano { *nanos } else { nanos / 1000 * 1000 };
            prop_assert_eq!(rec.header.timestamp.subsec_nanos(), expect_nanos);
            count += 1;
        }
        prop_assert_eq!(count, packets.len());
    }
}
