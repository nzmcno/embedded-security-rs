//! Files: number, names, form, and what the caller knows.

mod common;

use common::{check_files, check_one, ALL, GOOD_LIST, GOOD_REPOSITORY};
use embedded_sec_package_source_audit::{
    audit, ConfigFile, Coverage, FindingKind, Findings, Format, OpkgVariant, Setup, Severity,
    MAX_FILES, MAX_FILE_LEN,
};

#[test]
fn number_of_files() {
    assert_eq!(check_files(&[], ALL), ["all high NO-FILES"]);
    let list = ConfigFile::new(Format::AptList, "", GOOD_LIST.as_bytes());
    assert!(check_files(&[list; MAX_FILES], ALL).is_empty());
    assert_eq!(
        check_files(&[list; MAX_FILES + 1], ALL),
        ["all high TOO-MANY-FILES"]
    );
}

#[test]
fn what_the_caller_knows() {
    let partial = Setup::new(Coverage::Partial, OpkgVariant::Unknown);
    let empty = ConfigFile::new(Format::AptList, "", b"");
    assert_eq!(check_files(&[empty], partial), ["all info NOT-ALL-FILES"]);
    assert_eq!(check_files(&[empty], ALL), ["all low NO-SOURCE"]);
}

#[test]
fn wrong_formats() {
    let opkg = "option check_signature 1\n";
    let stanza = "Types: deb\nURIs: https://example.org/a\nSuites: ./\nTrusted: yes\n";
    // Nothing is said about missing sources, because a file was lost.
    for (format, text) in [
        (Format::AptList, opkg),
        (Format::AptList, stanza),
        (Format::AptSources, GOOD_LIST),
        (Format::AptConf, GOOD_LIST),
        (Format::ApkRepositories, GOOD_LIST),
        (Format::ApkConfig, GOOD_REPOSITORY),
        (Format::ApkRepositories, "APT::Get::Own \"1\";"),
    ] {
        assert_eq!(check_one(format, text), ["0 high WRONG-FORMAT"], "{text}");
    }
    assert_eq!(
        check_one(Format::OpkgConf, GOOD_LIST),
        ["0 high WRONG-FORMAT", "all medium SIGNATURE-NOT-SEEN"]
    );
    let named = ConfigFile::new(Format::AptList, "own.sources", stanza.as_bytes());
    assert_eq!(check_files(&[named], ALL), ["0 high WRONG-FORMAT"]);
}

#[test]
fn names() {
    let list = |name| ConfigFile::new(Format::AptList, name, GOOD_LIST.as_bytes());
    assert_eq!(
        check_files(&[list("/etc/apt/sources.list.d/own.list.bak"), list("a.list")], ALL),
        ["0 info FILE-NOT-READ"]
    );
    // apt accepts only a few characters.
    assert_eq!(
        check_files(&[list("own file.list"), list("a.list")], ALL),
        ["0 info FILE-NOT-READ"]
    );
    assert_eq!(
        check_files(&[list("a.list"), list("a.list")], ALL),
        ["1 low FILE-REPEATED -> 0"]
    );
}

#[test]
fn replaced_files_of_apk() {
    let http = b"http://example.org/own\n";
    let file = |name, text| ConfigFile::new(Format::ApkRepositories, name, text);
    assert_eq!(
        check_files(
            &[
                file("/lib/apk/repositories.d/own.list", &http[..]),
                file("/etc/apk/repositories.d/own.list", GOOD_REPOSITORY.as_bytes()),
            ],
            ALL
        ),
        ["0 info FILE-REPLACED -> 1"]
    );
}

#[test]
fn form() {
    let check = |text: &[u8]| {
        let file = ConfigFile::new(Format::OpkgConf, "", text);
        check_files(&[file], Setup::new(Coverage::AllFiles, OpkgVariant::Yocto))
    };
    let good = "option check_signature 1\nsrc/gz a https://example.org/a\n";
    assert_eq!(
        check(format!("{good}# a\0option force_checksum 1").as_bytes()),
        ["0:3 high NUL", "0:3 high CHECKSUM-IGNORED"]
    );
    assert_eq!(
        check(format!("{good}# a\roption force_checksum 1").as_bytes()),
        ["0:3 medium CR", "0:3 high CHECKSUM-IGNORED"]
    );
    assert_eq!(
        check(good.replace('\n', "\r\n").as_bytes()),
        ["0:1 medium CR"]
    );
    assert_eq!(
        check(format!("\u{FEFF}{good}").as_bytes()),
        ["0:1 medium MISLEADING-CHAR"]
    );
    assert_eq!(
        check(format!("{good}# \u{202E}").as_bytes()),
        ["0:3 low MISLEADING-CHAR"]
    );
    let wide: Vec<u8> = good.encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(
        check(&wide),
        ["0 high UTF16", "all medium SIGNATURE-NOT-SEEN"]
    );
    let large = vec![b'\n'; MAX_FILE_LEN + 1];
    assert_eq!(
        check(&large),
        ["0 high FILE-TOO-LARGE", "all medium SIGNATURE-NOT-SEEN"]
    );
}

#[test]
fn many_sources() {
    let text: String = (0..65)
        .map(|index| {
            format!("deb [signed-by=/k.gpg] https://example.org/a s{index} m\n")
        })
        .collect();
    assert_eq!(
        check_one(Format::AptList, &text),
        ["all info TOO-MANY-SOURCES"]
    );
    let suites: String = (0..17).map(|index| format!(" s{index}")).collect();
    let text = format!(
        "Types: deb\nURIs: https://example.org/a\nSuites:{suites}\nComponents: m\n\
         Signed-By: /k.gpg\n"
    );
    assert_eq!(
        check_one(Format::AptSources, &text),
        ["0:1 info TOO-MANY-SOURCES"]
    );
}

#[test]
fn package_managers_together() {
    let files = [
        ConfigFile::new(Format::ApkConfig, "", b"allow-untrusted\n"),
        ConfigFile::new(Format::AptConf, "", b"APT::Get::Force-Yes \"1\";\n"),
        ConfigFile::new(Format::OpkgConf, "", b"option force_checksum 1\n"),
    ];
    let partial = Setup::new(Coverage::Partial, OpkgVariant::Unknown);
    assert_eq!(
        check_files(&files, partial),
        [
            "all info NOT-ALL-FILES",
            "2:1 high CHECKSUM-IGNORED",
            "all medium SIGNATURE-NOT-SEEN",
            "1:1 high UNAUTHENTICATED",
            "0:1 high NO-SIGNATURE-CHECK",
        ]
    );
}

#[test]
fn full_results() {
    let text = b"deb [trusted=yes] http://example.org/a ./";
    let files = [ConfigFile::new(Format::AptList, "", text)];
    let none: Findings<0> = audit(&files, ALL);
    assert_eq!((none.len(), none.dropped()), (0, 2));
    assert_eq!(none.highest_severity(), Some(Severity::High));
    assert_eq!(none.contains(FindingKind::SourceTrusted), None);
}
