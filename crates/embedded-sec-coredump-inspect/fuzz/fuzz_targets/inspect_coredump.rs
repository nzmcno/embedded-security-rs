#![no_main]

use std::fmt::Write;

use embedded_sec_coredump_inspect::{
    inspect, panic_reason, segments, Context, MAX_PANIC_REASON_DISPLAY, MAX_PROGRAM_HEADERS,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The first two bytes choose a partition size; 0 means "not stated".
    let Some((size, image)) = data.split_first_chunk::<2>() else {
        return;
    };
    let context = match u16::from_le_bytes(*size) {
        0 => Context::new(),
        size => Context::new().with_partition_size(u32::from(size)),
    };

    if let Some(list) = segments(image, &context) {
        let mut count = 0;
        for segment in list {
            assert!(segment.available <= segment.file_size);
            count += 1;
        }
        assert!(count <= MAX_PROGRAM_HEADERS);
    }
    let mut output = String::new();
    if let Some(reason) = panic_reason(image, &context) {
        write!(output, "{reason}").unwrap();
        assert!(output.is_ascii());
        assert!(output.len() <= MAX_PANIC_REASON_DISPLAY + 3);
    }
    if let Ok(report) = inspect(image, &context) {
        assert_eq!(report.findings.dropped(), 0);
        for finding in &report.findings {
            write!(output, "{finding}").unwrap();
        }
        if image[..4] != [0xFF; 4] {
            assert!(report.may_disclose());
        }
    }
});
