#![no_main]

//! Audits the input as both kinds of texts and compares the results.

use embedded_sec_swupdate_config_audit::{
    audit_config, audit_description, FindingKind, Findings, Setup, Signatures, SwupdateVersion,
    UpdateServer,
};
use libfuzzer_sys::fuzz_target;

fn check(text: &[u8], all: &Findings<256>, few: &Findings<1>) {
    let lines = text.split(|byte| *byte == b'\n').count();
    if text.contains(&0) && all.dropped() == 0 {
        assert!(all.contains(FindingKind::FormatUnknown));
    }
    for finding in all.iter() {
        assert!(finding.to_string().contains(finding.kind.code()));
        for line in [finding.line, finding.related].into_iter().flatten() {
            assert!((1..=lines).contains(&(line as usize)));
        }
    }
    assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
    assert_eq!(few.highest_severity(), all.highest_severity());
}

fuzz_target!(|text: &[u8]| {
    let setups = [
        Setup::new(Signatures::Unknown),
        Setup::new(Signatures::Gpg).with_version(SwupdateVersion::OLDEST_COMPARED),
        Setup::new(Signatures::Cms).with_version(SwupdateVersion::NEWEST_COMPARED),
        Setup::new(Signatures::Required)
            .with_version(SwupdateVersion::NEWEST_COMPARED)
            .with_server(UpdateServer::Lua)
            .with_web_tls(),
    ];
    for setup in setups {
        check(text, &audit_config(text, setup), &audit_config(text, setup));
        let all = audit_description(text, setup);
        check(text, &all, &audit_description(text, setup));
    }
});
