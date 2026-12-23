#![no_main]

//! Audits two texts in one of the formats and checks places, counts and severities.

use embedded_sec_ipsec_config_audit::{
    audit, FindingKind, Findings, Format, Policy, Side, Source, Version,
};
use libfuzzer_sys::fuzz_target;

fn check(texts: &[&[u8]], findings: &Findings<256>) {
    for finding in findings.iter() {
        assert!(finding.to_string().contains(finding.kind.code()));
        assert!(finding.count > 0);
        for place in [finding.place, finding.related].into_iter().flatten() {
            let lines = texts[place.file].split(|byte| *byte == b'\n').count();
            assert!((1..=lines).contains(&(place.line as usize)));
        }
    }
    if findings.dropped() == 0 && findings.contains(FindingKind::Utf16) == Some(false) {
        let has_nul = texts.iter().any(|text| text.contains(&0));
        assert_eq!(findings.contains(FindingKind::NulByte), Some(has_nul));
    }
}

fuzz_target!(|input: (u8, &[u8], &[u8])| {
    let (choice, first, second) = input;
    let format = match choice % 4 {
        0 => Format::Swanctl,
        1 => Format::Strongswan,
        2 => Format::IpsecConf,
        _ => Format::IpsecSecrets,
    };
    let mut policy = Policy::new();
    if choice & 0x80 != 0 {
        policy = policy
            .with_version(Version::new(6, 2, 0))
            .with_all_files();
    }
    if choice & 0x20 != 0 {
        policy = policy.with_own_side(Side::Right);
    }
    let section = if choice & 0x40 != 0 {
        "charon.plugins"
    } else {
        ""
    };

    let sources = [
        Source::new(format, first),
        Source::new(format, second).within(section),
    ];
    let findings = audit(&sources, &policy);
    check(&[first, second], &findings);
    let few = audit::<1>(&sources, &policy);
    assert_eq!(
        few.len() + few.dropped(),
        findings.len() + findings.dropped()
    );
    assert_eq!(few.highest_severity(), findings.highest_severity());
});
