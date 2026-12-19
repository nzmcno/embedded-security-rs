#![no_main]

use embedded_sec_firmware_metadata::{assess, parse_image, ImagePolicy};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(img) = parse_image(data) else {
        return;
    };
    assert!(img.image_len() <= data.len());
    assert!(img.segments().len() <= 16);
    for s in img.segments() {
        assert!(img.segment_data(s).is_some());
    }
    let hash = img.verify_appended_hash();
    let _ = assess(&img, &ImagePolicy::esp32s3(), hash, |_| {});
});
