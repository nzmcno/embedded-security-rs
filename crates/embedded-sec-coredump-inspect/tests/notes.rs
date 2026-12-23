//! Notes: tasks, crashed task, application hash, panic text.

mod common;

use common::*;
use embedded_sec_coredump_inspect::{
    inspect, panic_reason, CrashedTask, Finding, Limit, NoteKind, Report, MAX_NOTES, MAX_TASKS,
};

/// The standard dump with other general notes.
fn image_with_info(notes: &[Vec<u8>]) -> Vec<u8> {
    let mut parts = s3_segments(0x0102);
    parts[SEG_INFO_NOTES] = note_segment(notes);
    s3_dump_with(&parts)
}

fn with_info(notes: &[Vec<u8>]) -> Report {
    inspect(&image_with_info(notes), &quiet_context()).unwrap()
}

/// The standard dump with other task notes.
fn with_tasks(notes: &[Vec<u8>]) -> Report {
    let mut parts = s3_segments(0x0102);
    parts[SEG_TASK_NOTES] = note_segment(notes);
    inspect(&s3_dump_with(&parts), &quiet_context()).unwrap()
}

fn has(report: &Report, expected: Finding) -> bool {
    report.findings.iter().any(|finding| *finding == expected)
}

fn s3_info(hash: &str) -> Vec<u8> {
    app_info(version_word(0x0102, CHIP_S3), hash)
}

#[test]
fn missing_notes() {
    let report = with_info(&[]);
    assert_eq!(report.crashed_task, CrashedTask::NotStated);
    assert_eq!(report.app_hash, None);
    assert_eq!(
        codes(&report),
        [
            "NOTE_MISSING",
            "NOTE_MISSING",
            "APP_HASH_MISSING",
            "TASK_STACKS_CAPTURED",
            "EXTRA_RAM_CAPTURED"
        ]
    );
    assert!(has(&report, Finding::NoteMissing(NoteKind::AppInfo)));
    assert!(has(&report, Finding::NoteMissing(NoteKind::ExtraInfo)));

    let report = with_tasks(&[]);
    assert!(has(&report, Finding::NoteMissing(NoteKind::TaskStatus)));
    assert!(has(
        &report,
        Finding::CrashedTaskNotListed { handle: TASK_A }
    ));
    // Without tasks, no segment can be recognised, but all of them are reported.
    assert_eq!(report.memory.stack_bytes, 0);
    assert_eq!(report.memory.captured_bytes, 1536);
}

#[test]
fn first_of_duplicate_notes_counts() {
    let mut notes = s3_info_notes(0x0102);
    notes.push(s3_info("fedcba9876543210"));
    notes.push(xtensa_extra_info(TASK_B, 5, 1));
    let report = with_info(&notes);
    assert_eq!(report.app_hash.unwrap().as_str(), APP_HASH);
    assert_eq!(report.exception_cause, Some(28));
    assert!(has(&report, Finding::NoteDuplicate(NoteKind::AppInfo)));
    assert!(has(&report, Finding::NoteDuplicate(NoteKind::ExtraInfo)));
}

#[test]
fn old_names_and_sizes() {
    // ESP-IDF v4.x: name "EXTRA_INFO", 148 bytes without the interrupt flag, and a name size
    // that counts the padding.
    let current = xtensa_extra_info(TASK_B, 3, 1);
    // 12 bytes note header, 16 bytes padded name, then the descriptor.
    let old = note("EXTRA_INFO\0", 677, &current[28..28 + 148]);
    let report = with_info(&[s3_info(APP_HASH), old]);
    assert_eq!(
        report.crashed_task,
        CrashedTask::Task {
            handle: TASK_B,
            index: Some(1)
        }
    );
    assert_eq!(report.exception_cause, Some(3));
    assert_eq!(report.in_interrupt, None);
    assert_eq!(
        codes(&report),
        ["TASK_STACKS_CAPTURED", "EXTRA_RAM_CAPTURED"]
    );
}

#[test]
fn crashed_task_marker_and_invalid_cause() {
    let report = with_info(&[
        s3_info(APP_HASH),
        xtensa_extra_info(0xDEAD_BEEF, 0xFFFF, 1),
    ]);
    assert_eq!(report.crashed_task, CrashedTask::Unidentified);
    assert_eq!(report.exception_cause, None);
    assert_eq!(report.in_interrupt, Some(true));
    assert!(has(&report, Finding::CrashedTaskUnknown));
}

#[test]
fn application_hash_variants() {
    let report = with_info(&[s3_info(""), xtensa_extra_info(TASK_A, 28, 0)]);
    assert!(has(&report, Finding::AppHashMissing));
    for bad in ["0123456", "not hex at all"] {
        let report = with_info(&[s3_info(bad), xtensa_extra_info(TASK_A, 28, 0)]);
        assert!(has(&report, Finding::AppHashMalformed), "{bad}");
        assert_eq!(report.app_hash, None);
    }
    let full = "ab".repeat(32);
    let report = with_info(&[s3_info(&full), xtensa_extra_info(TASK_A, 28, 0)]);
    assert_eq!(report.app_hash.unwrap().as_str(), full);
}

#[test]
fn version_word_in_the_notes_differs() {
    let report = with_info(&[
        app_info(version_word(0x0100, CHIP_S3), APP_HASH),
        xtensa_extra_info(TASK_A, 28, 0),
    ]);
    assert!(has(
        &report,
        Finding::NoteVersionMismatch {
            note: 0x0009_0100,
            header: 0x0009_0102
        }
    ));
}

#[test]
fn unknown_notes_are_counted() {
    let mut notes = s3_info_notes(0x0102);
    notes.push(note("ESP_UPTIME", 681, &[0; 8]));
    // Known type with another name.
    notes.push(note("ESP_CHIP_REV", 8266, &[0; 4]));
    let report = with_info(&notes);
    assert_eq!(report.notes.unknown, 2);
    assert!(has(&report, Finding::UnknownNotes { count: 2 }));
}

#[test]
fn malformed_note_ends_its_segment_only() {
    let mut broken = note("CORE", 1, &[0; 8]);
    put_u32(&mut broken, 4, u32::MAX);
    let report = with_tasks(&[xtensa_status(TASK_A, STACK_POINTER_A), broken]);
    assert_eq!(report.task_count(), 1);
    assert_eq!(report.notes.malformed, 1);
    assert_eq!(report.notes.app_info, 1);
    assert!(has(&report, Finding::NoteMalformed { count: 1 }));
}

#[test]
fn note_without_required_fields_is_malformed() {
    // Handle at 24..28 and stack pointer at 332..336 are required.
    for len in [0, 27, 28, 335] {
        let report = with_tasks(&[note("CORE", 1, &vec![0; len])]);
        assert_eq!(report.notes.malformed, 1, "{len}");
        assert_eq!(report.task_count(), 1);
    }
    let report = with_info(&[
        note("ESP_CORE_DUMP_INFO", 8266, &[0; 3]),
        note("ESP_EXTRA_INFO", 677, &[0; 3]),
    ]);
    assert_eq!(report.notes.malformed, 2);
    assert_eq!(report.crashed_task, CrashedTask::NotStated);
}

#[test]
fn note_limit() {
    // Twelve zero bytes are a complete note without name and descriptor.
    let report = with_info(&vec![vec![0; 12]; MAX_NOTES]);
    assert!(has(&report, Finding::LimitReached(Limit::Notes)));
    // Two task notes come first.
    assert_eq!(report.notes.unknown as usize, MAX_NOTES - 2);
}

#[test]
fn task_limit() {
    let tasks = vec![xtensa_status(TASK_A, STACK_POINTER_A); MAX_TASKS];
    assert!(!has(
        &with_tasks(&tasks),
        Finding::LimitReached(Limit::Tasks)
    ));
    let mut tasks = tasks;
    tasks.push(xtensa_status(TASK_B, STACK_POINTER_B));
    let report = with_tasks(&tasks);
    assert!(has(&report, Finding::LimitReached(Limit::Tasks)));
    assert_eq!(report.task_count() as usize, MAX_TASKS + 1);
}

#[test]
fn panic_text_needs_a_separate_call() {
    let mut notes = s3_info_notes(0x0102);
    notes.push(panic_details(b"task watchdog"));
    notes.push(panic_details(PANIC_TEXT.as_bytes()));
    let image = image_with_info(&notes);
    let report = inspect(&image, &quiet_context()).unwrap();
    let len = u32::try_from(PANIC_TEXT.len()).unwrap();
    assert_eq!(report.notes.panic_details, 2);
    assert_eq!(report.panic_reason_len, Some(len));
    assert!(has(&report, Finding::PanicReasonPresent { bytes: len }));

    // The last of several texts, as in ESP-IDF.
    let reason = panic_reason(&image, &quiet_context()).unwrap();
    assert_eq!(reason.to_string(), PANIC_TEXT);
    assert_eq!(reason.len(), PANIC_TEXT.len());

    assert!(panic_reason(&s3_dump(0x0102), &quiet_context()).is_none());
    assert!(panic_reason(&[0xFF; 4096], &quiet_context()).is_none());
}
