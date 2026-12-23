#![no_main]

//! Judges two texts as each kind of file for each cron program, and checks places,
//! counts and severities.

use embedded_sec_crontab_audit::{audit_crontabs, CronProgram, File, FileKind};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&[u8], &[u8])| {
    let texts = [input.0, input.1];
    let pairs = [
        (FileKind::System, FileKind::Directory),
        (FileKind::User, FileKind::Anacrontab),
        (FileKind::Allow, FileKind::Deny),
    ];
    let programs = [
        CronProgram::Debian,
        CronProgram::Cronie,
        CronProgram::BusyBox,
        CronProgram::Dcron,
        CronProgram::Unknown,
    ];
    for (first, second) in pairs {
        let files = [
            File::new(first, "root", texts[0]),
            File::new(second, "bob", texts[1]),
        ];
        for program in programs {
            let findings = audit_crontabs::<256>(&files, program);
            let few = audit_crontabs::<1>(&files, program);
            for finding in findings.iter() {
                assert!(finding.to_string().contains(finding.kind.code()));
                assert!(finding.count > 0);
                let place = finding.place.expect("files were given");
                let lines = texts[place.file].split(|&byte| byte == b'\n').count();
                assert!((1..=lines).contains(&(place.line as usize)));
            }
            assert_eq!(
                few.len() + few.dropped(),
                findings.len() + findings.dropped()
            );
            assert_eq!(few.highest_severity(), findings.highest_severity());
        }
    }
});
