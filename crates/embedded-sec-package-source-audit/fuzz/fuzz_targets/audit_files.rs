#![no_main]

//! Audits the input in every format, and checks lines and counts. For formats with lines, a
//! weak setting is added at the end and must be found.

use embedded_sec_package_source_audit::{
    audit, ConfigFile, Coverage, FindingKind, Findings, Format, OpkgVariant, Setup, MAX_FILE_LEN,
};
use libfuzzer_sys::fuzz_target;

const FORMATS: [(Format, &str, Option<FindingKind>); 6] = [
    (
        Format::OpkgConf,
        "\noption force_checksum 1\n",
        Some(FindingKind::ChecksumIgnored),
    ),
    (
        Format::AptList,
        "\ndeb [trusted=yes] https://example.org/own ./\n",
        Some(FindingKind::SourceTrusted),
    ),
    (
        Format::AptSources,
        "\n\nTypes: deb\nURIs: https://example.org/own\nSuites: ./\nTrusted: yes\n",
        Some(FindingKind::SourceTrusted),
    ),
    (
        Format::ApkConfig,
        "\nallow-untrusted\n",
        Some(FindingKind::NoSignatureCheck),
    ),
    // Any address is a source here, so there is nothing to find.
    (Format::ApkRepositories, "", None),
    // An open comment or scope hides or changes what follows.
    (Format::AptConf, "", None),
];

fuzz_target!(|text: &[u8]| {
    let setup = Setup::new(Coverage::AllFiles, OpkgVariant::Unknown);
    let lines = text.split(|byte| *byte == b'\n').count();
    for (format, weak, kind) in FORMATS {
        let files = [ConfigFile::new(format, "", text)];
        let findings: Findings<256> = audit(&files, setup);
        for finding in findings.iter() {
            assert!(finding.to_string().contains(finding.kind.code()));
            for place in [Some(finding.place), finding.related].into_iter().flatten() {
                if let Some(line) = place.line {
                    assert!((1..=lines).contains(&(line as usize)));
                }
            }
        }
        let few: Findings<1> = audit(&files, setup);
        assert_eq!(few.len() + few.dropped(), findings.len() + findings.dropped());
        assert_eq!(few.highest_severity(), findings.highest_severity());

        let Some(kind) = kind else {
            continue;
        };
        let joined = [text, weak.as_bytes()].concat();
        let files = [ConfigFile::new(format, "", &joined)];
        let findings: Findings<1024> = audit(&files, setup);
        // These texts are not judged at all, which is reported.
        let is_judged = joined.len() <= MAX_FILE_LEN
            && findings.contains(FindingKind::Utf16) == Some(false)
            && findings.contains(FindingKind::WrongFormat) == Some(false);
        if is_judged {
            assert_eq!(findings.contains(kind), Some(true));
        }
    }
});
