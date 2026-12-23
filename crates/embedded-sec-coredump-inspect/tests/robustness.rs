//! No panic, no false "nothing disclosed", no memory contents in any output.

mod common;

use common::*;
use embedded_sec_coredump_inspect::{
    inspect, panic_reason, segments, Context, Integrity, NotCheckedReason, Posture, Report,
    MAX_PROGRAM_HEADERS,
};
use proptest::prelude::*;

/// Call everything and check what must hold for any input.
fn exercise(image: &[u8], context: &Context) -> Option<Report> {
    if let Some(list) = segments(image, context) {
        let mut count = 0;
        for segment in list {
            assert!(segment.available <= segment.file_size);
            assert!(segment.available as usize <= image.len());
            count += 1;
        }
        assert!(count <= MAX_PROGRAM_HEADERS);
    }
    if let Some(reason) = panic_reason(image, context) {
        assert!(reason.to_string().is_ascii());
    }
    let report = inspect(image, context).ok()?;
    assert_eq!(report.findings.dropped(), 0);
    assert!(!report.findings.is_empty());
    for finding in &report.findings {
        assert!(finding.to_string().starts_with(finding.code()));
    }
    let memory = report.memory;
    let recognised = memory.control_block_bytes + memory.stack_bytes;
    assert!(recognised <= memory.captured_bytes);
    if !report.may_disclose() {
        let end = context
            .partition_size()
            .map_or(image.len(), |size| image.len().min(size as usize));
        for (index, &byte) in image[..end].iter().enumerate() {
            assert!(byte == 0xFF || (byte == 0 && (4..16).contains(&index)));
        }
    }
    Some(report)
}

#[test]
fn cut_at_every_byte() {
    for format in [0x0102, 0x0104] {
        let image = s3_dump(format);
        for len in 0..image.len() {
            let Some(report) = exercise(&image[..len], &quiet_context()) else {
                assert!(len < 8);
                continue;
            };
            assert!(report.may_disclose(), "{len}");
            assert!(codes(&report).contains(&"TRUNCATED"), "{len}");
            assert_eq!(
                report.integrity,
                Integrity::NotChecked(NotCheckedReason::Truncated),
                "{len}"
            );
            // 52 bytes of ELF header decide whether the ELF part can be read.
            let readable = len >= header_len(format) + 52;
            let expected = if readable {
                Posture::Dump
            } else {
                Posture::Unreadable
            };
            assert_eq!(report.posture, expected, "{len}");
        }
    }
}

#[test]
fn output_contains_no_memory_contents() {
    let mut parts = s3_segments(0x0102);
    let mut notes = s3_info_notes(0x0102);
    notes.push(panic_details(PANIC_TEXT.as_bytes()));
    parts[SEG_INFO_NOTES] = note_segment(&notes);
    let image = s3_dump_with(&parts);
    let context = Context::new();

    let report = inspect(&image, &context).unwrap();
    let list = segments(&image, &context).unwrap();
    let mut output = format!("{report:?} {report:#?} {list:?}");
    for segment in list {
        output += &format!("{segment:?}");
    }
    for finding in &report.findings {
        output += &format!("{finding}{finding:?}");
    }
    output += &format!("{:?}", panic_reason(&image, &context).unwrap());

    assert!(!output.contains("SECRET"));
    assert!(!output.contains("hunter2"));
    // "SECR" as a byte list, as a derived Debug would print it.
    assert!(!output.contains("83, 69, 67, 82"));
    // The stack pointer is a register value.
    assert!(!output.contains(&STACK_POINTER_A.to_string()));
}

fn any_context() -> impl Strategy<Value = Context> {
    proptest::option::of(0u32..20_000).prop_map(|size| match size {
        Some(size) => Context::new().with_partition_size(size),
        None => Context::new(),
    })
}

proptest! {
    #[test]
    fn arbitrary_bytes(
        image in proptest::collection::vec(any::<u8>(), 0..2048),
        context in any_context(),
    ) {
        exercise(&image, &context);
    }

    #[test]
    fn arbitrary_bytes_behind_a_valid_header(
        body in proptest::collection::vec(any::<u8>(), 0..2048),
        format in prop::sample::select(vec![0x0001u16, 0x0002, 0x0003, 0x0100, 0x0102, 0x0104]),
        chip in any::<u16>(),
    ) {
        let report = exercise(&container(format, chip, &body), &Context::new()).unwrap();
        prop_assert!(report.may_disclose());
        prop_assert!(!matches!(report.integrity, Integrity::Mismatch(_)));
    }

    #[test]
    fn changed_dump(
        changes in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..16),
        keep in any::<prop::sample::Index>(),
        context in any_context(),
    ) {
        let mut image = s3_dump(0x0102);
        // Favour the headers: half of the changes go to the first 300 bytes.
        for (number, (position, value)) in changes.iter().enumerate() {
            let range = if number % 2 == 0 { 300 } else { image.len() };
            image[position.index(range)] = *value;
        }
        exercise(&image, &context);
        exercise(&image[..=keep.index(image.len())], &context);
    }

    #[test]
    fn mostly_erased_partitions(
        position in 0usize..4096,
        value in any::<u8>(),
    ) {
        let mut partition = vec![0xFF; 4096];
        partition[position] = value;
        let report = exercise(&partition, &Context::new()).unwrap();
        let erased = value == 0xFF || (value == 0 && (4..16).contains(&position));
        prop_assert_eq!(report.may_disclose(), !erased);
    }
}
