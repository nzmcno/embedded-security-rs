//! Property tests: arbitrary or mutated input never panics and invariants hold.

mod common;

use embedded_sec_firmware_metadata::{assess, parse_image, ImagePolicy};
use proptest::prelude::*;

fn exercise(bytes: &[u8]) {
    if let Ok(img) = parse_image(bytes) {
        assert!(img.image_len() <= bytes.len());
        assert!(img.segments().len() <= 16);
        let expected_hashed = if img.appended_hash().is_some() {
            img.image_len() - 32
        } else {
            img.image_len()
        };
        assert_eq!(img.hashed_region().len(), expected_hashed);
        for s in img.segments() {
            assert!(img.segment_data(s).is_some());
        }
        let _ = img.app_descriptor();
        let mut n = 0usize;
        let emitted = assess(&img, &ImagePolicy::esp32s3(), img.unchecked_hash_status(), |_| {
            n += 1;
        });
        assert_eq!(emitted, n);
    }
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        exercise(&bytes);
    }

    #[test]
    fn mutated_valid_image_never_panics(
        pos in 0usize..448,
        val in any::<u8>(),
        cut in 0usize..=448,
    ) {
        let mut bytes = common::typical_s3().with_hash().build();
        let len = bytes.len();
        if let Some(b) = bytes.get_mut(pos % len) {
            *b = val;
        }
        bytes.truncate(cut.min(len));
        exercise(&bytes);
    }
}
