#![no_main]

use core::fmt::{self, Write};

use embedded_sec_efuse_posture::{
    decode, decode_le_bytes, Block0, Chip, Error, BLOCK0_BYTES, MAX_FINDINGS,
};
use libfuzzer_sys::fuzz_target;

/// Discards formatted output; exercises every `Display` path.
struct Sink;

impl Write for Sink {
    fn write_str(&mut self, _: &str) -> fmt::Result {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    // Byte form: Ok iff the length is exactly 24.
    match decode_le_bytes(Chip::Esp32S3, data) {
        Ok(posture) => {
            assert_eq!(data.len(), BLOCK0_BYTES);
            assert_eq!(posture.block0().to_le_bytes().as_slice(), data);
        }
        Err(e) => {
            assert_ne!(data.len(), BLOCK0_BYTES);
            assert_eq!(
                e,
                Error::InvalidLength {
                    expected: BLOCK0_BYTES,
                    actual: data.len()
                }
            );
        }
    }

    // Word form from the first 24 bytes (zero-padded): decoding is total.
    let mut buf = [0u8; BLOCK0_BYTES];
    for (dst, src) in buf.iter_mut().zip(data) {
        *dst = *src;
    }
    let Ok(block) = Block0::from_le_bytes(&buf) else {
        panic!("24-byte input must parse");
    };
    let Ok(posture) = decode(Chip::Esp32S3, &block) else {
        panic!("ESP32-S3 decoding must be total");
    };
    let findings = posture.findings();
    assert!(findings.len() <= MAX_FINDINGS);
    assert_eq!(findings.dropped(), 0);
    assert!(posture.active_digest_count() <= 3);
    let _ = write!(Sink, "{}", posture.report());
});
