#![no_main]

//! Audits the input as each file and for several releases, and compares the results.
//! The first byte also serves as a release.

use embedded_sec_bluez_config_audit::{audit, BluezVersion, ConfigFile, FindingKind, Findings};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| {
    let lines = text.split(|byte| *byte == b'\n').count();
    let minor = text.first().copied().unwrap_or_default();
    for file in [ConfigFile::Main, ConfigFile::Input, ConfigFile::Network] {
        for version in [
            None,
            Some(BluezVersion::new(5, minor)),
            Some(BluezVersion::NEWEST_COMPARED),
        ] {
            let findings: Findings<256> = audit(file, text, version);
            for finding in findings.iter() {
                assert!(finding.to_string().contains(finding.kind.code()));
                for line in [finding.line, finding.related].into_iter().flatten() {
                    assert!((1..=lines).contains(&(line as usize)));
                }
                // Nothing in a refused file may be judged.
                if findings.contains(FindingKind::FileRefused) == Some(true) {
                    assert!(finding.line.is_none() || finding.kind == FindingKind::FileRefused);
                }
            }

            let few: Findings<1> = audit(file, text, version);
            assert_eq!(few.len() + few.dropped(), findings.len() + findings.dropped());
            assert_eq!(few.highest_severity(), findings.highest_severity());
        }
    }
});
