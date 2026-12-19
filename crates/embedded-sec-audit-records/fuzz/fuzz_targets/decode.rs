//! Fuzz the strict binary decoder: no panics, and every accepted frame
//! re-encodes to exactly the consumed bytes (canonical encoding).
#![no_main]

use embedded_sec_audit_records::binary;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((record, used)) = binary::decode(data) {
        let mut buf = [0u8; binary::MAX_FRAME_LEN];
        let n = binary::encode(&record, &mut buf).expect("decoded record must re-encode");
        assert_eq!(&buf[..n], &data[..used]);
    }
    for item in binary::frames(data) {
        if item.is_err() {
            break;
        }
    }
});
