//! Characters, damaged texts, limits and facts about the texts.

mod common;

use common::{check_alone, list, newest, run, swanctl, IPSEC, SWANCTL};
use embedded_sec_ipsec_config_audit::{
    audit, FindingKind, Findings, Format, Policy, Severity, Source, Version,
};

#[test]
fn no_text() {
    let findings = audit::<4>(&[], &Policy::new());
    assert_eq!(findings.contains(FindingKind::NothingSupplied), Some(true));
    assert_eq!(findings.highest_severity(), Some(Severity::High));
}

#[test]
fn empty_texts() {
    check_alone(
        Format::Swanctl,
        newest(),
        &[
            ("", &["low IPS-FILE-EMPTY 1", "info IPS-NO-CONNECTIONS -"]),
            (
                "# a comment\n\n",
                &["low IPS-FILE-EMPTY 1", "info IPS-NO-CONNECTIONS -"],
            ),
        ],
    );
}

#[test]
fn characters() {
    let codes = |text: &[u8]| -> Vec<String> {
        let findings = audit::<8>(&[Source::new(Format::Swanctl, text)], &newest());
        let codes = findings.iter().map(|finding| finding.kind.code().to_string());
        codes.collect()
    };
    let with = |text: &str| codes(swanctl(1, text).as_bytes());
    assert_eq!(with("\u{FEFF}connections {"), ["IPS-BYTE-ORDER-MARK"]);
    assert_eq!(with("connections {\r"), ["IPS-CARRIAGE-RETURN"]);
    assert_eq!(with("connections { # \0"), ["IPS-NUL-BYTE"]);
    assert_eq!(with("connections { # \u{202E}"), ["IPS-MISLEADING-CHAR"]);
    let header = concat!("connections { # -----BEGIN ", "RSA PRIVATE KEY-----");
    assert_eq!(with(header), ["IPS-PRIVATE-KEY-IN-TEXT"]);
    assert_eq!(codes(b"\xFF\xFEa\0"), ["IPS-UTF16", "IPS-NO-CONNECTIONS"]);
}

#[test]
fn damaged_texts() {
    let cut = SWANCTL.strip_suffix("}\n").expect("the last bracket");
    assert_eq!(
        list(&[(Format::Swanctl, cut)], newest()),
        ["high IPS-BRACE-UNMATCHED 23"]
    );
    let config = swanctl(5, "    proposals = \"aes256gcm16-prfsha384-ecp384");
    assert_eq!(
        list(&[(Format::Swanctl, config.as_str())], newest()),
        ["high IPS-QUOTE-OPEN 5"]
    );
    for (line, text, expected) in [
        (13, "revocation = strict }\nremote-2 {\nid = gw.example", "medium IPS-BRACE-IN-VALUE 13"),
        (13, "revocation = strict#comment", "low IPS-HASH-IN-VALUE 13"),
        (2, "gateway.example {", "medium IPS-NAME-WITH-DOT 2"),
    ] {
        let config = swanctl(line, text);
        let found = list(&[(Format::Swanctl, config.as_str())], newest());
        assert!(found.iter().any(|finding| finding == expected), "{text}");
    }
    let config = format!("{SWANCTL}{SWANCTL}");
    let findings = run(&[(Format::Swanctl, config.as_str())], newest());
    assert_eq!(findings.contains(FindingKind::SectionRepeated), Some(true));
    assert_eq!(findings.contains(FindingKind::SettingRepeated), Some(true));
    assert_eq!(findings.highest_severity(), Some(Severity::Low));
}

#[test]
fn files_that_were_not_given() {
    let config = format!("{SWANCTL}include conf.d/*.conf\n");
    let sources = [(Format::Swanctl, config.as_str())];
    assert_eq!(list(&sources, newest()), ["high IPS-INCLUDE 24"]);
    assert_eq!(list(&sources, newest().with_all_files()), ["info IPS-INCLUDE 24"]);
}

#[test]
fn versions() {
    let with = |major, minor, patch| {
        let policy = Policy::new().with_version(Version::new(major, minor, patch));
        list(&[(Format::Swanctl, SWANCTL)], policy)
    };
    assert_eq!(with(5, 4, 0), ["medium IPS-VERSION-OLD -"]);
    assert!(with(5, 5, 1).is_empty() && with(6, 2, 3).is_empty());
    assert_eq!(with(7, 0, 0), ["info IPS-VERSION-NEW -"]);
}

#[test]
fn a_later_text_wins() {
    let further = "connections {\n gateway {\n proposals = des-sha256-ecp384\n }\n}\n";
    let findings = run(
        &[(Format::Swanctl, SWANCTL), (Format::Swanctl, further)],
        newest(),
    );
    let broken = findings
        .iter()
        .find(|finding| finding.kind == FindingKind::CipherBroken)
        .expect("DES is reported");
    let place = broken.place.expect("with its place");
    assert_eq!((place.file, place.line), (1, 3));
    assert_eq!(broken.option, Some("proposals"));
    assert_eq!(findings.highest_severity(), Some(Severity::High));
}

#[test]
fn all_formats_together() {
    // The findings come in the order of the documentation.
    let sources = [
        (Format::IpsecSecrets, ": BLISS a.pem\n"),
        (Format::IpsecConf, IPSEC),
        (Format::Swanctl, SWANCTL),
        (Format::Strongswan, "charon {\n user = root\n}\n"),
    ];
    assert_eq!(
        list(&sources, newest()),
        ["low IPS-RUNS-AS-ROOT 2", "medium IPS-SETTING-UNKNOWN 1"]
    );
}

#[test]
fn more_than_fits() {
    // One section around, and 159 names: the last one has no room.
    let mut config = String::from("connections {\n");
    for index in 0..159 {
        config += &format!("c{index} {{\n}}\n");
    }
    config += "}\n";
    let findings = audit::<2>(
        &[Source::new(Format::Swanctl, config.as_bytes())],
        &newest(),
    );
    assert_eq!(findings.contains(FindingKind::TooLarge), Some(true));
    assert!(findings.dropped() > 0);

    let mut config = String::from("connections {\n a {\n");
    for index in 0..321 {
        config += &format!("x{index} = 1\n");
    }
    config += "}\n}\n";
    let findings = audit::<1>(
        &[Source::new(Format::Swanctl, config.as_bytes())],
        &newest(),
    );
    assert_eq!(findings.contains(FindingKind::TooLarge), Some(true));
}

#[test]
fn work_is_limited() {
    // 30 connections inherit 30 children: more than 512 pairs.
    let mut config = String::from("base {\n children {\n");
    for index in 0..30 {
        config += &format!("c{index} {{\n}}\n");
    }
    config += "}\n}\nconnections {\n";
    for index in 0..30 {
        config += &format!("a{index} : base {{\n}}\n");
    }
    config += "}\n";
    let findings: Findings<512> = audit(
        &[Source::new(Format::Swanctl, config.as_bytes())],
        &newest(),
    );
    assert_eq!(findings.contains(FindingKind::TooLarge), Some(true));
}
