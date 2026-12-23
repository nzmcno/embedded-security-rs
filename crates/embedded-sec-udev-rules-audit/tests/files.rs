//! Several files.

mod common;

use common::{check_files, short};
use embedded_sec_udev_rules_audit::{audit_files, Findings, RulesFile, MAX_FILES};

const OPEN: &str = "KERNEL==\"mem\", MODE=\"0666\"\n";
const CLOSED: &str = "KERNEL==\"mem\", MODE=\"0600\"\n";

#[test]
fn order_of_names() {
    let files = [("90-b.rules", OPEN), ("10-a.rules", CLOSED)];
    assert_eq!(check_files(&files), "high WRITABLE-BY-ALL(Memory) 0:1>1:1");
    let files = [("10-b.rules", OPEN), ("90-a.rules", CLOSED)];
    assert_eq!(check_files(&files), "high WRITABLE-BY-ALL(Memory) 0:1");
}

#[test]
fn files_with_the_same_name() {
    // An empty file switches the other one off.
    let files = [
        ("/usr/lib/udev/rules.d/50-a.rules", OPEN),
        ("/etc/udev/rules.d/50-a.rules", ""),
    ];
    assert_eq!(
        check_files(&files),
        "info NO-RULES 1:0, info FILE-REPLACED 0:0>1:0"
    );
    let files = [
        ("/etc/udev/rules.d/50-a.rules", CLOSED),
        ("50-a.rules", OPEN),
    ];
    assert_eq!(
        check_files(&files),
        "medium FILE-REPEATED 1:0>0:0, high WRITABLE-BY-ALL(Memory) 1:1>0:1"
    );
}

#[test]
fn files_that_are_not_read() {
    let files = [("50-a.rules.bak", OPEN), ("50-b.rules", CLOSED)];
    assert_eq!(check_files(&files), "medium FILE-NOT-READ 0:0");
}

#[test]
fn number_of_files() {
    assert_eq!(check_files(&[]), "high NO-FILES 0");
    let mut files = vec![RulesFile::new("a.rules", b"MODE=\"0600\""); MAX_FILES];
    let findings: Findings<128> = audit_files(&files);
    // All but the first have a name that was there before.
    assert_eq!((findings.len(), findings.dropped()), (MAX_FILES - 1, 0));
    files.push(RulesFile::new("a.rules", b""));
    let findings: Findings<128> = audit_files(&files);
    assert_eq!(short(&findings), "high TOO-MANY-FILES 0");
}

#[test]
fn a_label_belongs_to_its_file() {
    let files = [
        ("10-a.rules", "SUBSYSTEM!=\"usb\", GOTO=\"end\"\n"),
        ("20-b.rules", "MODE=\"0666\"\nLABEL=\"end\"\n"),
    ];
    assert_eq!(
        check_files(&files),
        "medium LABEL-MISSING 0:1, high WRITABLE-BY-ALL(AllDevices) 1:1"
    );
}
