#![no_main]

//! Audits two texts as sudoers files and the first one as `doas.conf`, and checks places,
//! counts and severities.

use embedded_sec_sudoers_audit::{
    audit_doas, audit_sudoers, File, Findings, Policy, Program, Version,
};
use libfuzzer_sys::fuzz_target;

fn check(findings: &Findings<256>, few: &Findings<1>, texts: &[&[u8]]) {
    for finding in findings.iter() {
        assert!(finding.to_string().contains(finding.kind.code()));
        assert!(finding.count > 0);
        for place in [finding.place, finding.related].into_iter().flatten() {
            let lines = texts[place.file].split(|&byte| byte == b'\n').count();
            assert!((1..=lines).contains(&(place.line as usize)));
        }
    }
    assert_eq!(
        few.len() + few.dropped(),
        findings.len() + findings.dropped()
    );
    assert_eq!(few.highest_severity(), findings.highest_severity());
}

fuzz_target!(|input: (&[u8], &[u8])| {
    let texts = [input.0, input.1];
    let files = [
        File::new("/etc/sudoers", texts[0]),
        File::new("/etc/sudoers.d/a", texts[1]),
    ];
    let policies = [
        Policy::new(Program::Unknown),
        Policy::new(Program::SudoRs).with_all_files(),
        Policy::new(Program::Sudo(Version::new(1, 9, 17, 2))).with_administrators(&["%wheel"]),
    ];
    for policy in policies {
        check(
            &audit_sudoers(&files, &policy),
            &audit_sudoers(&files, &policy),
            &texts,
        );
        check(
            &audit_doas(texts[0], &policy),
            &audit_doas(texts[0], &policy),
            &texts,
        );
    }
});
