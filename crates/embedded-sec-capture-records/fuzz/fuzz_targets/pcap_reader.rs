#![no_main]
//! Feeds arbitrary bytes to the classic pcap reader. Invariants: no panic,
//! bounded record count, captured data length matches the header.

use embedded_sec_capture_records::{validate_pcap, PcapReader, ReadLimits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = ReadLimits::new(4096, 1024);
    if let Ok(reader) = PcapReader::new(data, limits) {
        let snaplen = reader.header().snaplen();
        let mut n: u32 = 0;
        for item in reader {
            n += 1;
            assert!(n <= 1025);
            if let Ok(rec) = item {
                assert_eq!(rec.data.len() as u64, u64::from(rec.header.captured_len));
                assert!(rec.header.captured_len <= snaplen);
                assert!(rec.header.captured_len <= 4096);
            }
        }
    }
    let _ = validate_pcap(data, limits);
});
