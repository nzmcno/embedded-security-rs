#![no_main]

//! Audits two texts for each program and checks places, counts and severities.

use embedded_sec_time_sync_config_audit::{
    audit, audit_keys, Clock, FindingKind, Findings, Policy, Program, Version,
};
use libfuzzer_sys::fuzz_target;

fn check(files: &[&[u8]], findings: &Findings<256>) {
    for finding in findings.iter() {
        assert!(finding.to_string().contains(finding.kind.code()));
        assert!(finding.count > 0);
        for place in [finding.place, finding.related].into_iter().flatten() {
            let lines = files[place.file].split(|byte| *byte == b'\n').count();
            assert!((1..=lines).contains(&(place.line as usize)));
        }
    }
    if findings.dropped() == 0 && findings.contains(FindingKind::Utf16) == Some(false) {
        let has_nul = files.iter().any(|text| text.contains(&0));
        assert_eq!(findings.contains(FindingKind::NulByte), Some(has_nul));
    }
}

fuzz_target!(|input: (u8, &[u8], &[u8])| {
    let (choice, first, second) = input;
    let program = match choice % 5 {
        0 => Program::Chrony,
        1 => Program::Ntpd,
        2 => Program::Ntpsec,
        3 => Program::Timesyncd,
        _ => Program::BusyboxNtpd,
    };
    let mut policy = Policy::new(program);
    if choice & 0x80 != 0 {
        policy = policy
            .with_version(Version::new(4, 6, 1))
            .with_clock(Clock::NoBattery)
            .with_firewall();
    }

    let files = [first, second];
    let findings = audit(&files, &policy);
    check(&files, &findings);
    let few = audit::<1>(&files, &policy);
    assert_eq!(
        few.len() + few.dropped(),
        findings.len() + findings.dropped()
    );
    assert_eq!(few.highest_severity(), findings.highest_severity());

    if program != Program::Timesyncd {
        check(&[first], &audit_keys(first, &policy));
    }
});
