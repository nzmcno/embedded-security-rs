//! Properties that hold for every text.

use embedded_sec_package_source_audit::{
    audit, ConfigFile, Coverage, FindingKind, Findings, Format, OpkgVariant, Setup, Severity,
};
use proptest::prelude::*;

static FORMATS: [Format; 6] = [
    Format::OpkgConf,
    Format::AptList,
    Format::AptSources,
    Format::AptConf,
    Format::ApkRepositories,
    Format::ApkConfig,
];

static SETUPS: [Setup; 4] = [
    Setup::new(Coverage::Partial, OpkgVariant::Unknown),
    Setup::new(Coverage::AllFiles, OpkgVariant::Unknown),
    Setup::new(Coverage::AllFiles, OpkgVariant::OpenWrt),
    Setup::new(Coverage::AllFiles, OpkgVariant::Yocto),
];

static PIECES: [&str; 40] = [
    "option ",
    "check_signature",
    "force_checksum 0",
    "src/gz own ",
    "dest ram /tmp",
    "deb ",
    "[trusted=no arch=amd64] ",
    "[signed-by=/k.gpg",
    "https://example.org/a ",
    "http://own:word@example.org/b/ ",
    "mirror+file:/etc/mirrors ",
    "cdrom:[Disc 1]/ ",
    "stable main",
    "./",
    "Types: deb",
    "URIs: ",
    "Suites: ",
    "Components: main",
    "Enabled: no",
    "Trusted: ",
    "Signed-By:",
    "-----BEGIN",
    "APT::Get::AllowUnauthenticated ",
    "Binary::apt::",
    "\"true\";",
    "\"no\"",
    "{",
    "};",
    "::",
    "/*",
    "*/",
    "// ",
    "#clear APT;",
    "allow-untrusted",
    "check-certificate=no",
    "set a=b",
    "@edge ",
    " ",
    "\n",
    "\r\n",
];

fn text() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            2 => prop::sample::select(&PIECES[..]),
            1 => Just("\n"),
        ],
        0..40,
    )
    .prop_map(|pieces| pieces.concat())
}

/// Whether a kind was found, or the text was not judged at all, which is High as well.
fn is_found(findings: &Findings<512>, kind: FindingKind) -> bool {
    findings.contains(kind) == Some(true)
        || findings.contains(FindingKind::WrongFormat) == Some(true)
}

proptest! {
    #[test]
    fn any_bytes(
        bytes in prop::collection::vec(any::<u8>(), 0..400),
        format in prop::sample::select(&FORMATS[..]),
        setup in prop::sample::select(&SETUPS[..]),
    ) {
        check(format, setup, &bytes);
    }

    #[test]
    fn likely_texts(
        text in text(),
        format in prop::sample::select(&FORMATS[..]),
        setup in prop::sample::select(&SETUPS[..]),
    ) {
        check(format, setup, text.as_bytes());
    }

    #[test]
    fn weak_settings_are_found_behind_any_text(
        text in text(),
        setup in prop::sample::select(&SETUPS[..]),
    ) {
        for (format, weak, kind) in [
            (
                Format::OpkgConf,
                "\noption force_checksum 1\n",
                FindingKind::ChecksumIgnored,
            ),
            (
                Format::AptList,
                "\ndeb [trusted=yes] https://example.org/own ./\n",
                FindingKind::SourceTrusted,
            ),
            (
                Format::AptSources,
                "\n\nTypes: deb\nURIs: https://example.org/own\nSuites: ./\nTrusted: yes\n",
                FindingKind::SourceTrusted,
            ),
            (
                Format::ApkConfig,
                "\nallow-untrusted\n",
                FindingKind::NoSignatureCheck,
            ),
        ] {
            let text = format!("{text}{weak}");
            let files = [ConfigFile::new(format, "", text.as_bytes())];
            let findings: Findings<512> = audit(&files, setup);
            prop_assert_eq!(findings.dropped(), 0);
            prop_assert!(is_found(&findings, kind), "{:?}", format);
        }
    }

    #[test]
    fn spelling_does_not_matter(
        name in prop::sample::select(vec!["Trusted", "trusted", "TRUSTED"]),
        value in prop::sample::select(vec![
            "yes", "Yes", "true", "1", "on", "with", "enable", "\"yes\"", "'True'",
        ]),
        blank in prop::sample::select(vec!["", " ", "\t", "\n "]),
    ) {
        let text = format!(
            "Types: deb\nURIs: https://example.org/a\nSuites: ./\n{name}:{blank}{value}\n"
        );
        let files = [ConfigFile::new(Format::AptSources, "", text.as_bytes())];
        let findings: Findings<512> = audit(&files, SETUPS[1]);
        prop_assert_eq!(findings.highest_severity(), Some(Severity::High));
    }

    #[test]
    fn files_in_any_order(
        first in text(),
        second in text(),
        format in prop::sample::select(&FORMATS[..]),
        setup in prop::sample::select(&SETUPS[..]),
    ) {
        let (one, two) = match format {
            Format::AptList => ("10a.list", "20b.list"),
            Format::AptSources => ("10a.sources", "20b.sources"),
            Format::ApkRepositories => ("repositories", "20b.list"),
            _ => ("10a.conf", "20b.conf"),
        };
        let one = ConfigFile::new(format, one, first.as_bytes());
        let two = ConfigFile::new(format, two, second.as_bytes());
        let forward: Findings<512> = audit(&[one, two], setup);
        let backward: Findings<512> = audit(&[two, one], setup);
        // Findings about the form come in the order of the slice, so only counts are
        // compared.
        prop_assert_eq!(forward.len(), backward.len());
        prop_assert_eq!(forward.highest_severity(), backward.highest_severity());
        for finding in forward.iter() {
            prop_assert_eq!(backward.contains(finding.kind), Some(true));
        }
    }
}

fn check(format: Format, setup: Setup, text: &[u8]) {
    let files = [ConfigFile::new(format, "", text)];
    let all: Findings<1024> = audit(&files, setup);
    let last = text.split(|byte| *byte == b'\n').count();
    for finding in all.iter() {
        for place in [Some(finding.place), finding.related].into_iter().flatten() {
            assert!(place.file.is_none() || place.file == Some(0));
            if let Some(line) = place.line {
                assert!((1..=last).contains(&(line as usize)));
            }
        }
        assert_eq!(all.contains(finding.kind), Some(true));
    }
    let two: Findings<2> = audit(&files, setup);
    assert_eq!(two.len() + two.dropped(), all.len() + all.dropped());
    assert_eq!(two.highest_severity(), all.highest_severity());
    assert!(two.iter().eq(all.iter().take(2)));
}
