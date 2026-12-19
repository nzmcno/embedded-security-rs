#![no_main]
//! Decodes arbitrary bytes as a metadata record; anything accepted must
//! re-encode to the same 28 bytes.

use embedded_sec_capture_records::{CaptureRecordMeta, META_RECORD_LEN};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(meta) = CaptureRecordMeta::decode(data) {
        assert!(meta.original_len >= meta.captured_len);
        assert_eq!(&meta.encode()[..], &data[..META_RECORD_LEN]);
    }
});
