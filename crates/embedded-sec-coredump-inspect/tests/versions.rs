//! Every known format, its header layout and its checksum.

mod common;

use common::*;
use embedded_sec_coredump_inspect::{
    crc32_le, inspect, ChecksumKind, ChipId, CrashedTask, DumpVersion, Finding, Integrity,
    MemoryKind, NotCheckedReason, Posture,
};

/// Expected result for an undamaged image.
fn intact(format: u16) -> Integrity {
    if !uses_sha256(format) {
        Integrity::Valid(ChecksumKind::Crc32)
    } else if cfg!(feature = "sha2") {
        Integrity::Valid(ChecksumKind::Sha256)
    } else {
        Integrity::NotChecked(NotCheckedReason::FeatureDisabled)
    }
}

#[test]
fn reference_crc_has_the_published_check_value() {
    assert_eq!(reference_crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(reference_crc32(MARKER), crc32_le(0, MARKER));
}

#[test]
fn every_elf_format_is_analysed() {
    for format in [0x0100, 0x0101, 0x0102, 0x0103, 0x0104] {
        let image = s3_dump(format);
        let report = inspect(&image, &quiet_context()).unwrap();
        assert_eq!(report.posture, Posture::Dump, "{format:#06x}");
        assert_eq!(report.integrity, intact(format), "{format:#06x}");

        let header = report.header.unwrap();
        assert_eq!(header.version, DumpVersion::from_raw(format));
        assert_eq!(header.chip, ChipId::Esp32S3);
        assert_eq!(header.data_len as usize, image.len());
        // Formats 0x0100 and 0x0101 have no chip revision, 0x0104 has no counts.
        assert_eq!(header.chip_revision.is_some(), format >= 0x0102);
        assert_eq!(header.counts.is_some(), format != 0x0104);

        let mut expected = vec!["TASK_STACKS_CAPTURED", "EXTRA_RAM_CAPTURED"];
        if matches!(report.integrity, Integrity::NotChecked(_)) {
            expected.insert(0, "INTEGRITY_NOT_CHECKED");
        }
        assert_eq!(codes(&report), expected, "{format:#06x}");
    }
}

#[test]
fn contents_of_the_standard_dump() {
    let report = inspect(&s3_dump(0x0102), &quiet_context()).unwrap();
    assert_eq!(report.task_count(), 2);
    assert_eq!(
        report.crashed_task,
        CrashedTask::Task {
            handle: TASK_A,
            index: Some(0)
        }
    );
    assert_eq!(report.exception_cause, Some(28));
    assert_eq!(report.in_interrupt, Some(false));
    assert_eq!(report.app_hash.unwrap().as_str(), APP_HASH);
    assert_eq!(report.panic_reason_len, None);

    let core_file = report.core_file.unwrap();
    assert_eq!(core_file.program_headers, 7);
    assert_eq!(core_file.program_headers_read, 7);
    assert_eq!(core_file.machine, EM_XTENSA);

    let memory = report.memory;
    assert_eq!(memory.load_segments, 5);
    assert_eq!(memory.captured_bytes, 1536);
    assert_eq!(memory.missing_bytes, 0);
    assert_eq!(memory.control_block_bytes, 704);
    assert_eq!(memory.stack_bytes, 768);
    assert_eq!(memory.other(MemoryKind::RtcFast).bytes, 64);
    assert_eq!(memory.other(MemoryKind::Dram).segments, 0);
    assert_eq!(memory.overlapping_pairs, Some(0));
}

#[test]
fn uart_image_without_padding() {
    // Two trailing bytes make the body unaligned, so padding would be visible.
    let mut body = elf(EM_XTENSA, &s3_segments(0x0102));
    body.extend([0; 2]);
    let image = container_unpadded(0x0102, CHIP_S3, &body);
    assert_ne!(image.len(), container(0x0102, CHIP_S3, &body).len());
    let report = inspect(&image, &quiet_context()).unwrap();
    assert_eq!(report.integrity, Integrity::Valid(ChecksumKind::Crc32));
    assert_eq!(report.posture, Posture::Dump);
}

#[test]
fn binary_formats_are_recognised_but_not_analysed() {
    for format in [0x0001, 0x0002, 0x0003] {
        let image = container(format, CHIP_S3, &marker(200));
        let report = inspect(&image, &quiet_context()).unwrap();
        assert_eq!(report.posture, Posture::Unreadable);
        assert!(report.may_disclose());
        assert_eq!(report.integrity, Integrity::Valid(ChecksumKind::Crc32));
        assert_eq!(
            codes(&report),
            ["UNSUPPORTED_VERSION", "CONTENT_UNREADABLE"]
        );
        let counts = report.header.unwrap().counts.unwrap();
        assert_eq!(counts.memory_segments.is_some(), format != 0x0001);
    }
}

#[test]
fn oldest_format_may_lack_a_checksum() {
    // ESP-IDF v4.0 over UART: the stated length ends with the body.
    let mut image = container_unpadded(0x0001, 0, &marker(200));
    image.truncate(16 + 200);
    put_u32(&mut image, 0, 16 + 200);
    let report = inspect(&image, &quiet_context()).unwrap();
    assert_eq!(
        report.integrity,
        Integrity::NotChecked(NotCheckedReason::ChecksumMaybeAbsent)
    );
    assert_eq!(
        codes(&report),
        [
            "UNSUPPORTED_VERSION",
            "INTEGRITY_NOT_CHECKED",
            "CONTENT_UNREADABLE"
        ]
    );
}

#[test]
fn unknown_format_is_not_harmless() {
    let mut image = s3_dump(0x0102);
    image[4..6].copy_from_slice(&0x0105u16.to_le_bytes());
    let report = inspect(&image, &quiet_context()).unwrap();
    assert_eq!(report.posture, Posture::Unreadable);
    assert!(report.may_disclose());
    assert_eq!(
        report.integrity,
        Integrity::NotChecked(NotCheckedReason::UnknownFormat)
    );
    assert_eq!(
        codes(&report),
        [
            "UNKNOWN_VERSION",
            "INTEGRITY_NOT_CHECKED",
            "CONTENT_UNREADABLE"
        ]
    );
}

#[test]
fn bare_elf_file() {
    let image = elf(EM_XTENSA, &s3_segments(0x0102));
    let report = inspect(&image, &quiet_context()).unwrap();
    assert_eq!(report.posture, Posture::Dump);
    assert_eq!(report.header, None);
    assert_eq!(
        report.integrity,
        Integrity::NotChecked(NotCheckedReason::NoChecksumField)
    );
    // The chip is unknown, so the RTC segment cannot be classified.
    assert_eq!(report.memory.other(MemoryKind::Unknown).bytes, 64);
    assert_eq!(
        codes(&report),
        [
            "BARE_ELF",
            "INTEGRITY_NOT_CHECKED",
            "TASK_STACKS_CAPTURED",
            "EXTRA_RAM_CAPTURED"
        ]
    );
}

#[test]
fn riscv_dump() {
    // Interrupt flag at offset 4 of the extra info.
    let extra = [0x3FC9_1000u32.to_le_bytes(), 1u32.to_le_bytes()].concat();
    let segments = [
        note_segment(&[riscv_status(0x3FC9_1000, 0x3FC9_5010)]),
        load(0x3FC9_1000, 352),
        load(0x3FC9_5000, 512),
        note_segment(&[
            app_info(version_word(0x0102, CHIP_C3), APP_HASH),
            note("ESP_EXTRA_INFO", 677, &extra),
        ]),
    ];
    let image = container(0x0102, CHIP_C3, &elf(EM_RISCV, &segments));
    let report = inspect(&image, &quiet_context()).unwrap();
    assert_eq!(codes(&report), ["TASK_STACKS_CAPTURED"]);
    assert_eq!(report.exception_cause, None);
    assert_eq!(report.in_interrupt, Some(true));
    assert_eq!(report.memory.stack_bytes, 512);
}

#[test]
fn every_flipped_bit_breaks_the_crc() {
    let image = s3_dump(0x0102);
    // Bytes 0 to 7 change how the image is read; see the other tests.
    for offset in (8..image.len()).step_by(37).chain([image.len() - 1]) {
        let mut damaged = image.clone();
        damaged[offset] ^= 0x10;
        let report = inspect(&damaged, &quiet_context()).unwrap();
        assert_eq!(
            report.integrity,
            Integrity::Mismatch(ChecksumKind::Crc32),
            "offset {offset}"
        );
        assert!(codes(&report).contains(&"INTEGRITY_FAILED"));
    }
}

#[test]
fn damaged_sha256_image_is_never_valid() {
    let mut image = s3_dump(0x0104);
    let last = image.len() - 1;
    image[last] ^= 1;
    let report = inspect(&image, &quiet_context()).unwrap();
    let expected = if cfg!(feature = "sha2") {
        Integrity::Mismatch(ChecksumKind::Sha256)
    } else {
        Integrity::NotChecked(NotCheckedReason::FeatureDisabled)
    };
    assert_eq!(report.integrity, expected);
}

#[test]
fn checksum_kind_follows_the_version_word() {
    // The same bytes, declared as SHA-256: 0x0103 has the same header size as 0x0102.
    let mut image = s3_dump(0x0102);
    image[4] = 0x03;
    let report = inspect(&image, &quiet_context()).unwrap();
    assert!(!matches!(report.integrity, Integrity::Valid(_)));
}

#[test]
fn unknown_and_mismatching_chips() {
    let body = elf(EM_XTENSA, &s3_segments(0x0102));
    let report = inspect(&container(0x0102, 0xFFFF, &body), &quiet_context()).unwrap();
    assert!(report
        .findings
        .iter()
        .any(|finding| *finding == Finding::UnknownChip { chip: 0xFFFF }));
    assert!(!codes(&report).contains(&"MACHINE_MISMATCH"));

    // Xtensa ELF file, RISC-V chip.
    let report = inspect(&container(0x0102, CHIP_C3, &body), &quiet_context()).unwrap();
    assert!(codes(&report).contains(&"MACHINE_MISMATCH"));
    // The info note still names the ESP32-S3.
    assert!(codes(&report).contains(&"NOTE_VERSION_MISMATCH"));
}
