//! Program headers and segments: roles, damage and limits.

mod common;

use common::*;
use embedded_sec_coredump_inspect::{
    inspect, segments, Finding, Limit, MemoryKind, Report, SegmentKind, SegmentRole,
    MAX_PROGRAM_HEADERS,
};

/// Report for the standard ELF file after `change`, in an intact container.
fn changed(change: impl FnOnce(&mut Vec<u8>)) -> Report {
    let mut body = elf(EM_XTENSA, &s3_segments(0x0102));
    change(&mut body);
    inspect(&container(0x0102, CHIP_S3, &body), &quiet_context()).unwrap()
}

fn has(report: &Report, expected: Finding) -> bool {
    report.findings.iter().any(|finding| *finding == expected)
}

#[test]
fn segment_list_of_the_standard_dump() {
    let image = s3_dump(0x0104);
    let list: Vec<_> = segments(&image, &quiet_context()).unwrap().collect();
    assert_eq!(list.len(), 7);
    let roles: Vec<_> = list.iter().map(|segment| segment.role).collect();
    assert_eq!(
        roles,
        [
            SegmentRole::Other,
            SegmentRole::TaskControlBlock,
            SegmentRole::TaskStack,
            SegmentRole::TaskControlBlock,
            SegmentRole::TaskStack,
            SegmentRole::Other,
            SegmentRole::Other,
        ]
    );
    assert_eq!(list[SEG_TASK_NOTES].kind, SegmentKind::Note);
    assert_eq!(list[SEG_RTC].kind, SegmentKind::Load);
    assert_eq!(list[SEG_RTC].memory, MemoryKind::RtcFast);

    let stack = list[SEG_STACK_A];
    assert_eq!(stack.index, 2);
    assert_eq!(stack.address, 0x3FC9_5000);
    assert_eq!(stack.file_size, 512);
    assert_eq!(stack.available, 512);
    assert_eq!(stack.memory, MemoryKind::Dram);
    // The first segment starts behind seven program headers.
    assert_eq!(list[0].file_offset, 52 + 7 * 32);
}

#[test]
fn whole_dram_capture_is_not_mistaken_for_a_stack() {
    // One section holds both control blocks and both stacks, as with
    // CONFIG_ESP_COREDUMP_CAPTURE_DRAM and statically allocated tasks.
    let mut all = s3_segments(0x0102);
    let info = all.remove(SEG_INFO_NOTES);
    let parts = [
        all.remove(SEG_TASK_NOTES),
        load(0x3FC9_0000, 0x9000),
        info,
    ];
    let report = inspect(&s3_dump_with(&parts), &quiet_context()).unwrap();
    assert_eq!(report.memory.stack_bytes, 0);
    assert_eq!(report.memory.other(MemoryKind::Dram).bytes, 0x9000);
    // Every task is covered, although no segment belongs to one alone.
    assert_eq!(
        codes(&report),
        ["TASK_STACKS_CAPTURED", "EXTRA_RAM_CAPTURED"]
    );
}

#[test]
fn stack_start_may_lie_one_kibibyte_below_the_pointer() {
    for (start, role) in [
        (STACK_POINTER_A - 1024, SegmentRole::TaskStack),
        (STACK_POINTER_A - 1028, SegmentRole::Other),
        (STACK_POINTER_A + 4, SegmentRole::Other),
    ] {
        let mut parts = s3_segments(0x0102);
        parts[SEG_STACK_A] = load(start, 2048);
        let image = s3_dump_with(&parts);
        let segment = segments(&image, &quiet_context())
            .unwrap()
            .nth(SEG_STACK_A)
            .unwrap();
        assert_eq!(segment.role, role, "start {start:#x}");
    }
}

#[test]
fn placeholder_stack_is_not_counted_as_ram() {
    let mut parts = s3_segments(0x0102);
    // ESP-IDF reads the constant frame as a solicited one, so a1 in the note is 0.
    parts[SEG_TASK_NOTES] = note_segment(&[
        xtensa_status(TASK_A, STACK_POINTER_A),
        xtensa_status(TASK_B, 0),
    ]);
    parts[SEG_STACK_B] = load(0x2000_0000, 256);
    let report = inspect(&s3_dump_with(&parts), &quiet_context()).unwrap();
    assert_eq!(report.memory.placeholder_bytes, 256);
    assert_eq!(report.memory.captured_bytes, 1536 - 256);
    assert!(has(&report, Finding::TaskStackCorrupted { count: 1 }));
    assert!(!codes(&report).contains(&"TASK_MEMORY_MISSING"));
}

/// Report for a RISC-V dump of tasks A and B with these stack pointers and stack segments.
fn riscv_report(stacks: [(u32, Seg); 2]) -> Report {
    let extra = [TASK_A.to_le_bytes(), [0; 4]].concat();
    let [(pointer_a, stack_a), (pointer_b, stack_b)] = stacks;
    let parts = [
        note_segment(&[
            riscv_status(TASK_A, pointer_a),
            riscv_status(TASK_B, pointer_b),
        ]),
        load(TASK_A, 352),
        stack_a,
        load(TASK_B, 352),
        stack_b,
        note_segment(&[
            app_info(version_word(0x0102, CHIP_C3), APP_HASH),
            note("ESP_EXTRA_INFO", 677, &extra),
        ]),
    ];
    let image = container(0x0102, CHIP_C3, &elf(EM_RISCV, &parts));
    inspect(&image, &quiet_context()).unwrap()
}

#[test]
fn riscv_placeholder_stacks_in_both_address_ranges() {
    // Up to ESP-IDF v6.0 and from v6.1 on. A frame has 148 bytes, and every copy holds the end
    // of the first one as its stack pointer.
    for base in [0x2000_0000, 0x7000_0000] {
        let report = riscv_report([
            (base + 148, load(base, 148)),
            (base + 148, load(base + 148, 148)),
        ]);
        assert_eq!(report.memory.placeholder_bytes, 296, "{base:#x}");
        assert_eq!(
            codes(&report),
            ["TASK_STACKS_CAPTURED", "TASK_STACK_CORRUPTED"],
            "{base:#x}"
        );
    }
}

#[test]
fn riscv_task_that_never_ran() {
    // Its initial frame is cleared, so the stack pointer is 0 and its stack is not recognised.
    let report = riscv_report([
        (STACK_POINTER_A, load(0x3FC9_5000, 512)),
        (0, load(0x3FC9_8000, 256)),
    ]);
    assert_eq!(report.memory.stack_bytes, 512);
    assert_eq!(
        codes(&report),
        ["TASK_STACKS_CAPTURED", "EXTRA_RAM_CAPTURED"]
    );
}

#[test]
fn missing_task_memory() {
    let mut parts = s3_segments(0x0102);
    parts.remove(SEG_STACK_B);
    let report = inspect(&s3_dump_with(&parts), &quiet_context()).unwrap();
    assert!(has(&report, Finding::TaskMemoryMissing { count: 1 }));
}

#[test]
fn addresses_outside_the_map_stay_unknown() {
    let mut parts = s3_segments(0x0102);
    parts[SEG_RTC] = load(0x1234_0000, 64);
    let report = inspect(&s3_dump_with(&parts), &quiet_context()).unwrap();
    assert!(has(
        &report,
        Finding::ExtraRamCaptured {
            memory: MemoryKind::Unknown,
            segments: 1,
            bytes: 64
        }
    ));
}

#[test]
fn every_kind_of_extra_memory_is_reported_once() {
    let mut parts = s3_segments(0x0102);
    for address in [
        0x3FCA_0000,
        0x3FCA_1000,
        0x4037_8000,
        0x600F_F000,
        0x5000_0000,
        0x3C10_0000,
        0x0000_1000,
    ] {
        parts.insert(SEG_INFO_NOTES, load(address, 16));
    }
    let report = inspect(&s3_dump_with(&parts), &quiet_context()).unwrap();
    let kinds: Vec<_> = report
        .findings
        .iter()
        .filter_map(|finding| match finding {
            Finding::ExtraRamCaptured { memory, .. } => Some(*memory),
            _ => None,
        })
        .collect();
    assert_eq!(kinds, MemoryKind::ALL);
    assert_eq!(report.memory.other(MemoryKind::Dram).segments, 2);
}

#[test]
fn huge_segment() {
    let report = changed(|body| {
        put_u32(body, ph_field(SEG_STACK_A, PH_FILE_SIZE), u32::MAX);
    });
    assert!(has(&report, Finding::SegmentBeyondData { count: 1 }));
    assert!(has(&report, Finding::SegmentAddressOverflow { count: 1 }));
    assert!(has(&report, Finding::SegmentSizeMismatch { count: 1 }));
    // The four segments behind it start inside its stated file range.
    assert!(has(&report, Finding::SegmentFileOverlap { count: 4 }));
    assert!(report.memory.missing_bytes > u64::from(u32::MAX) - 0x1_0000);
    // Only bytes that exist are counted as captured.
    assert!(report.memory.captured_bytes < 0x1_0000);
}

#[test]
fn segment_offset_behind_the_data() {
    let report = changed(|body| {
        put_u32(body, ph_field(SEG_RTC, PH_OFFSET), u32::MAX);
    });
    assert!(has(&report, Finding::SegmentBeyondData { count: 1 }));
    assert_eq!(report.memory.missing_bytes, 64);
    assert_eq!(report.memory.captured_bytes, 1536 - 64);
}

#[test]
fn overlapping_file_ranges() {
    let report = changed(|body| {
        // Task B's stack points at the data of the first segment.
        put_u32(body, ph_field(SEG_STACK_B, PH_OFFSET), 52 + 7 * 32);
    });
    assert!(has(&report, Finding::SegmentFileOverlap { count: 1 }));

    let report = changed(|body| {
        // The program header table presented as memory.
        put_u32(body, ph_field(SEG_TASK_NOTES, PH_OFFSET), 52);
    });
    assert!(has(&report, Finding::SegmentFileOverlap { count: 1 }));
}

#[test]
fn overlapping_addresses() {
    let mut parts = s3_segments(0x0102);
    // Covers task A's control block completely and touches nothing else.
    parts[SEG_RTC] = load(TASK_A - 0x100, 0x400);
    let report = inspect(&s3_dump_with(&parts), &quiet_context()).unwrap();
    assert_eq!(report.memory.overlapping_pairs, Some(1));
    assert!(has(&report, Finding::SegmentAddressOverlap { pairs: 1 }));
}

#[test]
fn memory_size_mismatch() {
    let report = changed(|body| {
        put_u32(body, ph_field(SEG_RTC, PH_MEMORY_SIZE), 128);
    });
    assert_eq!(
        codes(&report),
        [
            "TASK_STACKS_CAPTURED",
            "EXTRA_RAM_CAPTURED",
            "SEGMENT_SIZE_MISMATCH"
        ]
    );
}

#[test]
fn unexpected_program_header_types() {
    let report = changed(|body| {
        put_u32(body, ph_field(SEG_RTC, PH_TYPE), 0x6474_E551);
    });
    assert!(has(&report, Finding::UnknownSegments { count: 1 }));

    // PT_NULL entries are unused by definition.
    let report = changed(|body| put_u32(body, ph_field(SEG_RTC, PH_TYPE), 0));
    assert_eq!(codes(&report), ["TASK_STACKS_CAPTURED"]);
}

#[test]
fn program_header_table_behind_the_data() {
    let report = changed(|body| body[44..46].copy_from_slice(&0xFFFFu16.to_le_bytes()));
    assert!(codes(&report).contains(&"PROGRAM_HEADERS_TRUNCATED"));

    let report = changed(|body| put_u32(body, 28, u32::MAX));
    assert!(has(
        &report,
        Finding::ProgramHeadersTruncated {
            declared: 7,
            present: 0
        }
    ));
    assert!(report.may_disclose());
}

#[test]
fn program_header_limit() {
    // Unused entries of type PT_NULL, one more than the limit.
    let count = MAX_PROGRAM_HEADERS + 1;
    let mut body = elf(EM_XTENSA, &[]);
    body[44..46].copy_from_slice(&u16::try_from(count).unwrap().to_le_bytes());
    body.resize(52 + 32 * count, 0);
    let report = inspect(&container(0x0102, CHIP_S3, &body), &quiet_context()).unwrap();
    assert!(has(&report, Finding::LimitReached(Limit::ProgramHeaders)));
    assert_eq!(report.memory.overlapping_pairs, None);
}

#[test]
fn not_a_core_file() {
    // ET_EXEC instead of ET_CORE, and an ARM machine.
    let report = changed(|body| body[16] = 2);
    assert!(has(&report, Finding::ElfTypeUnexpected { file_type: 2 }));
    let report = changed(|body| body[18] = 0x28);
    assert!(has(&report, Finding::MachineMismatch { machine: 0x28 }));
}

#[test]
fn unusable_elf_header() {
    for (offset, value) in [(0, 0), (4, 2), (5, 2), (42, 31)] {
        let report = changed(|body| body[offset] = value);
        assert_eq!(
            codes(&report),
            ["ELF_HEADER_INVALID", "CONTENT_UNREADABLE"],
            "offset {offset}"
        );
        assert!(report.may_disclose());
    }
}
