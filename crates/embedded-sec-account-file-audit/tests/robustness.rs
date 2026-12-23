//! No text from the files in any output, and no panic on any input.

mod common;

use common::{audit, good_hash, z, GROUP, PASSWD, SHADOW};
use embedded_sec_account_file_audit::{
    audit_account_files, visit_findings, AccountFile, AccountFiles, FileInput, FileOrigin, Finding,
    FindingKind, Report, MAX_LINES,
};
use proptest::prelude::*;

/// Everything that can be printed about the files.
fn printed(files: &AccountFiles<'_>) -> String {
    let report: Report<64> = audit_account_files(files, FileOrigin::ReleasedImage);
    assert_eq!(report.dropped(), 0);
    let mut text = format!("{files:?} {report:?}");
    for finding in report.iter() {
        text.push_str(&format!(" {finding} {finding:?}"));
    }
    text
}

/// Lines with a hash, intact and damaged. No word of them is a word in a message.
fn lines_with(hash: &str) -> Vec<String> {
    let numbers = "19000:0:99999:7:::";
    vec![
        format!("qqname:{hash}:{numbers}\n"),
        format!("qqname:!{hash}:{numbers}\n"),
        // A colon is missing, doubled, or replaced by a newline.
        format!("qqname{hash}:{numbers}\n"),
        format!("{hash}:{numbers}\n"),
        format!("qqname::{hash}:{numbers}\n"),
        format!("qqname\n{hash}\n{numbers}\n"),
        format!("qqname:x:{hash}:{hash}:{hash}:{hash}:{hash}\n"),
        format!("qqname:x:0:{hash}\n"),
        format!("#qqname:{hash}\n"),
        format!("+{hash}\n"),
        hash.to_owned(),
    ]
}

#[test]
fn nothing_from_the_files_is_printed() {
    for hash in [
        good_hash(),
        // With `!` in front, a DES hash for musl.
        z(12),
        z(13),
        format!("$1${}${}", z(8), z(22)),
        format!("$2b$09${}", z(53)),
        format!("$y$zzz${}${}", z(22), z(43)),
        z(40),
    ] {
        for line in lines_with(&hash) {
            let bytes = FileInput::Supplied(line.as_bytes());
            let text = printed(&AccountFiles::new(bytes, bytes, bytes));
            assert!(!text.contains("zz") && !text.contains("qq"), "{text}");
            assert!(!text.contains("100000"), "{text}");
        }
    }
}

#[test]
fn output_does_not_depend_on_the_characters_of_a_hash() {
    let hash = good_hash();
    let other = hash.replace('z', "y");
    for (line, other_line) in lines_with(&hash).into_iter().zip(lines_with(&other)) {
        assert_eq!(audit(&line, &line, &line), audit(&other_line, &other_line, &other_line));
    }
}

#[test]
fn equal_hashes_are_not_reported() {
    let audit_two = |first: &str, second: &str| {
        audit(
            "a:x:1000:1000::/:/bin/sh\nb:x:1001:1000::/:/bin/sh\n",
            &format!("a:{first}:19000:0:99999:7:::\nb:{second}:19000:0:99999:7:::\n"),
            "",
        )
    };
    let hash = good_hash();
    let other = hash.replace('z', "y");
    assert_eq!(audit_two(&hash, &hash), audit_two(&hash, &other));
}

#[test]
fn the_exact_cost_is_not_revealed() {
    let field = |rounds: u32| {
        let hash = format!("$6$rounds={rounds}${}${}", z(16), z(86));
        audit("", &format!("root:{hash}:19000:0:99999:7:::\n"), "")
    };
    assert_eq!(field(1000), field(4999));
    assert_eq!(field(5000), field(99_999));
    assert_eq!(field(100_000), field(9_999_999));
}

fn visited(files: &AccountFiles<'_>) -> Vec<Finding> {
    let mut all = Vec::new();
    visit_findings(files, FileOrigin::ReleasedImage, |finding| all.push(finding));
    all
}

fn check_invariants(passwd: &[u8], shadow: &[u8], group: &[u8]) -> Result<(), TestCaseError> {
    let files = AccountFiles::new(
        FileInput::Supplied(passwd),
        FileInput::Supplied(shadow),
        FileInput::Supplied(group),
    );
    let all = visited(&files);
    for finding in &all {
        let bytes = match finding.file {
            AccountFile::Passwd => passwd,
            AccountFile::Shadow => shadow,
            AccountFile::Group => group,
        };
        let line_count = bytes.split(|&byte| byte == b'\n').count();
        if let Some(line) = finding.line {
            prop_assert!(line >= 1 && line as usize <= line_count.min(MAX_LINES));
            if let FindingKind::DuplicateName { first_line }
            | FindingKind::DuplicateId { first_line } = finding.kind
            {
                prop_assert!(first_line >= 1 && first_line < line);
            }
        }
        prop_assert!(finding.to_string().contains("AFA-"));
    }

    let report = audit_account_files::<4>(&files, FileOrigin::ReleasedImage);
    prop_assert_eq!(report.len() + report.dropped(), all.len());
    prop_assert!(report.iter().eq(all.iter().take(4)));
    prop_assert_eq!(
        report.highest_severity(),
        all.iter().map(|finding| finding.severity).max()
    );
    Ok(())
}

/// Text made of the characters that have a meaning, and a few others.
fn account_text() -> impl Strategy<Value = Vec<u8>> {
    let characters = b"::::::\n\n\r\0#+-!*$$xx01569yab, ".to_vec();
    prop::collection::vec(prop::sample::select(characters), 0..300)
}

proptest! {
    #[test]
    fn arbitrary_bytes(
        passwd in prop::collection::vec(any::<u8>(), 0..300),
        shadow in prop::collection::vec(any::<u8>(), 0..300),
        group in prop::collection::vec(any::<u8>(), 0..300),
    ) {
        check_invariants(&passwd, &shadow, &group)?;
    }

    #[test]
    fn arbitrary_account_text(
        passwd in account_text(),
        shadow in account_text(),
        group in account_text(),
    ) {
        check_invariants(&passwd, &shadow, &group)?;
    }

    /// Damage at one place of otherwise usual files.
    #[test]
    fn one_changed_byte(at in any::<prop::sample::Index>(), value in any::<u8>()) {
        let mut passwd = PASSWD.as_bytes().to_vec();
        let mut shadow = SHADOW.as_bytes().to_vec();
        let mut group = GROUP.as_bytes().to_vec();
        for file in [&mut passwd, &mut shadow, &mut group] {
            let at = at.index(file.len());
            file[at] = value;
        }
        check_invariants(&passwd, &shadow, &group)?;
    }

    /// Whatever the spelling, UID 0 modulo 2^32 is noticed.
    #[test]
    fn uid_0_is_always_found(factor in 0u64..1000, zeros in 0usize..5) {
        let uid = format!("{}{}", "0".repeat(zeros), factor << 32);
        let line = format!("user:*:{uid}:1000::/:/bin/false\n");
        prop_assert!(audit(&line, "", "").contains(&"high AFA-UID0 passwd:3".to_owned()));
    }
}
