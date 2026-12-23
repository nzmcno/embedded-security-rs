#![no_main]

//! Audits the input as both kinds of files and compares the results. A byte 0xFE
//! separates the main file from the fallback file; it occurs in no UTF-8 text.

use embedded_sec_mender_config_audit::{
    audit_client, audit_connect, File, Findings, Source, Version,
};
use libfuzzer_sys::fuzz_target;

fn check(texts: [&[u8]; 2], all: &Findings<256>, few: &Findings<1>) {
    let lines = texts.map(|text| text.split(|byte| *byte == b'\n').count());
    for finding in all.iter() {
        assert!(finding.to_string().contains(finding.kind.code()));
        let last = match finding.file {
            Some(File::Main) => lines[0],
            Some(File::Fallback) => lines[1],
            None => 0,
        };
        for line in [finding.line, finding.related].into_iter().flatten() {
            assert!((1..=last).contains(&(line as usize)));
        }
    }
    assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
    assert_eq!(few.highest_severity(), all.highest_severity());
}

fuzz_target!(|input: &[u8]| {
    let mut parts = input.splitn(2, |byte| *byte == 0xFE);
    let main = parts.next().unwrap_or_default();
    let fallback = parts.next().unwrap_or_default();
    let texts = [main, fallback];
    let [main, fallback] = texts.map(Source::Text);
    let versions = [
        None,
        Some(Version::OLDEST_CONNECT),
        Some(Version::NEWEST_CONNECT),
        Some(Version::new(3, 5, 3)),
        Some(Version::NEWEST_CLIENT),
    ];
    for version in versions {
        check(
            texts,
            &audit_client(main, fallback, version),
            &audit_client(main, fallback, version),
        );
        check(
            texts,
            &audit_connect(main, fallback, version),
            &audit_connect(main, fallback, version),
        );
    }
});
