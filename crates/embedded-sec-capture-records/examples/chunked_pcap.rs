//! Writes synthetic frames into a small fixed buffer in chunks, as firmware
//! would before flushing each chunk to flash or a serial link, then validates
//! the reassembled file. Host example; the library itself is `no_std`.

use embedded_sec_capture_records::{
    validate_pcap, CaptureRecordMeta, Direction, LinkType, PcapHeader, PcapWriter, ReadLimits,
    SliceSink, Timestamp, WriteError,
};

/// Synthetic Ethernet II frame between locally administered addresses
/// (02:00:00:00:00:02 <- 02:00:00:00:00:01), EtherType 0x88B5 (local experimental).
const FRAME: [u8; 20] = [
    0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x88, 0xB5, 1, 2,
    3, 4, 5, 6,
];

fn main() {
    const SNAPLEN: u32 = 16;
    // Each chunk can hold at least one maximal record (16-byte header + SNAPLEN).
    let mut chunk = [0u8; 64];
    let mut storage: Vec<u8> = Vec::new(); // stands in for flash / UART

    let header = PcapHeader::new(LinkType::Ethernet, SNAPLEN).expect("non-zero snaplen");
    let mut writer = PcapWriter::new(SliceSink::new(&mut chunk), header).expect("header fits");

    for i in 0..5u32 {
        let ts = Timestamp::new(1_000 + i, 0).expect("valid timestamp");
        loop {
            match writer.write_packet(ts, &FRAME) {
                Ok(record) => {
                    let meta = CaptureRecordMeta::new(
                        ts,
                        LinkType::Ethernet,
                        record.captured_len,
                        record.original_len,
                    )
                    .expect("writer guarantees original >= captured")
                    .with_direction(Direction::Inbound);
                    println!("logged metadata record: {:02x?}", meta.encode());
                    break;
                }
                Err(WriteError::InsufficientCapacity { .. }) => {
                    storage.extend_from_slice(writer.sink().filled());
                    writer.sink_mut().clear();
                }
                Err(e) => panic!("unexpected writer error: {e}"),
            }
        }
    }
    storage.extend_from_slice(writer.sink().filled());

    let summary = validate_pcap(&storage, ReadLimits::default()).expect("valid pcap");
    println!(
        "{} bytes, {} records, {} truncated to snaplen",
        storage.len(),
        summary.records,
        summary.truncated_records
    );
}
