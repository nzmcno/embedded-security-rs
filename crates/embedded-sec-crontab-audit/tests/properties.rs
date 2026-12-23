//! Properties for texts made at random.

mod common;

use common::list;
use embedded_sec_crontab_audit::{audit_crontabs, CronProgram, File, FileKind, FindingKind};
use proptest::prelude::*;

const KINDS: [FileKind; 6] = [
    FileKind::System,
    FileKind::Directory,
    FileKind::User,
    FileKind::Anacrontab,
    FileKind::Allow,
    FileKind::Deny,
];

const PROGRAMS: [CronProgram; 5] = [
    CronProgram::Debian,
    CronProgram::Cronie,
    CronProgram::BusyBox,
    CronProgram::Dcron,
    CronProgram::Unknown,
];

/// Pieces of commands that reach many parts of the reader when they are put together.
const PIECES: [&str; 36] = [
    "sh", " ", " ", " ", "-c", "'", "\"", "$(", ")", "`", ";", "|", "&&", "||", "&", "(", "<", ">", "2>&1", "\\",
    "%", "cd", "/tmp", "/a", "su", "sudo", "-u", "root", "curl", "http://a", "find", "-exec", "{}", "*", "$X", "A=b",
];

proptest! {
    /// Arbitrary bytes give no panic, and places exist.
    #[test]
    fn any_bytes(text in proptest::collection::vec(any::<u8>(), 0..300)) {
        let lines = text.split(|&byte| byte == b'\n').count();
        for kind in KINDS {
            for program in PROGRAMS {
                let files = [File::new(kind, "a", &text)];
                let all = audit_crontabs::<256>(&files, program);
                let one = audit_crontabs::<1>(&files, program);
                for finding in all.iter() {
                    let place = finding.place.unwrap();
                    prop_assert_eq!(place.file, 0);
                    prop_assert!((1..=lines).contains(&(place.line as usize)));
                }
                prop_assert_eq!(all.len() + all.dropped(), one.len() + one.dropped());
                prop_assert_eq!(all.highest_severity(), one.highest_severity());
            }
        }
    }

    /// Commands put together from pieces give no panic, and at most 64 findings, which
    /// `list` checks.
    #[test]
    fn any_command(pieces in proptest::collection::vec(0..PIECES.len(), 0..40)) {
        let command: String = pieces.into_iter().map(|index| PIECES[index]).collect();
        let text = format!("1 2 * * * a {command}\n");
        for program in PROGRAMS {
            list(&[(FileKind::User, "root", text.as_str())], program);
        }
    }

    /// Words without a special meaning in front do not hide a program.
    #[test]
    fn a_program_is_found_behind_any_harmless_command(
        words in "[a-z0-9 ./_-]{0,60}",
        separator in prop::sample::select(vec![";", "&&", "||", "|", "&"]),
    ) {
        let text = format!("1 2 * * * a {words} {separator} /tmp/b\n");
        for program in PROGRAMS {
            let files = [File::new(FileKind::User, "root", text.as_bytes())];
            let findings = audit_crontabs::<16>(&files, program);
            prop_assert_eq!(findings.contains(FindingKind::ProgramWritable), Some(true));
        }
    }

    /// Any time within the bounds is read and exists.
    #[test]
    fn plain_times(minute in 0u8..60, hour in 0u8..24, day in 1u8..29, month in 1u8..13) {
        let text = format!("{minute} {hour} {day} {month} * a\n{minute} {hour} * * {} a\n", day % 8);
        for program in PROGRAMS {
            prop_assert_eq!(
                list(&[(FileKind::User, "root", text.as_str())], program),
                ["info NOT-JUDGED 0:1"]
            );
        }
    }
}
