//! Files that cannot be judged as a whole, and how the text is read.

mod common;

use common::{list, show};
use embedded_sec_openwrt_config_audit::{audit, ConfigFile, FindingKind, Policy, Severity};

const FILES: [ConfigFile; 6] = [
    ConfigFile::Wireless,
    ConfigFile::Firewall,
    ConfigFile::Dropbear,
    ConfigFile::Uhttpd,
    ConfigFile::Dhcp,
    ConfigFile::Rpcd,
];

fn first(file: ConfigFile, text: Option<&[u8]>) -> String {
    let findings = audit::<4, 8>(file, text, &Policy::new());
    let shown = findings.iter().next().map(show);
    shown.unwrap()
}

#[test]
fn nothing_to_judge_is_never_clean() {
    for file in FILES {
        assert_eq!(first(file, None), "high OWA-FILE-MISSING -");
        for text in ["", "\n\n", "# config only as a comment\n", " \t\r\n"] {
            let findings = audit::<4, 8>(file, Some(text.as_bytes()), &Policy::new());
            assert_eq!(findings.contains(FindingKind::FileEmpty), Some(true));
            assert_eq!(findings.highest_severity(), Some(Severity::High));
        }
        assert_eq!(first(file, Some(b"\xFF\xFEc\0")), "high OWA-UTF16 -");
        // A file of something else.
        assert_eq!(
            first(file, Some(b"config other\n")),
            "low OWA-SECTION-UNKNOWN 1"
        );
        let findings = audit::<4, 8>(file, Some(b"config other\n"), &Policy::new());
        assert_eq!(findings.contains(FindingKind::SectionMissing), Some(true));
        // No room at all.
        let findings = audit::<0, 0>(file, Some(b"config zone\nconfig login"), &Policy::new());
        assert!(!findings.is_empty());
        assert_eq!(findings.contains(FindingKind::WifiOpen), None);
    }
}

#[test]
fn sections_beyond_the_capacity() {
    let text = "config dhcp\n\toption interface 'lan'\n".repeat(5) + "config dnsmasq\n";
    let findings = audit::<4, 8>(ConfigFile::Dhcp, Some(text.as_bytes()), &Policy::new());
    let shown: Vec<_> = findings.iter().map(show).collect();
    // Not "no dnsmasq section": there is one that did not fit.
    assert_eq!(shown, ["high OWA-TOO-MANY-SECTIONS 9"]);
}

#[test]
fn the_last_value_of_a_repeated_option_counts() {
    let text = "config dnsmasq\noption rebind_protection 1\noption rebind_protection 0\n";
    assert_eq!(
        list(ConfigFile::Dhcp, text),
        ["medium OWA-OPTION-REPEATED 3", "medium OWA-DNS-REBIND-OFF 3"]
    );
    let text = "config dnsmasq\noption rebind_protection 0\noption rebind_protection 1\n";
    assert_eq!(
        list(ConfigFile::Dhcp, text),
        ["medium OWA-OPTION-REPEATED 3"]
    );
}

#[test]
fn a_section_continued_later() {
    let text = "config dnsmasq 'main'\noption localservice 1\n\
                config dhcp 'lan'\noption interface lan\n\
                config dnsmasq 'main'\noption rebind_protection no\n";
    assert_eq!(
        list(ConfigFile::Dhcp, text),
        ["medium OWA-SECTION-REPEATED 5", "medium OWA-DNS-REBIND-OFF 6"]
    );
}

#[test]
fn spellings_of_one_statement() {
    for line in [
        "option rebind_protection 0",
        "\toption\trebind_protection\t'0'",
        "option 'rebind_protection' \"0\"",
        "option rebind_protection 0# off",
        "option rebind_protection disabled",
        "option rebind_\\\nprotection off",
    ] {
        let text = format!("config dnsmasq\n{line}\n");
        assert_eq!(
            list(ConfigFile::Dhcp, &text),
            ["medium OWA-DNS-REBIND-OFF 2"],
            "{line}"
        );
    }
}

#[test]
fn a_missing_quote() {
    // The rest of the file is part of the value.
    let text = "config dnsmasq\noption domain 'lan\noption rebind_protection 0\n";
    assert_eq!(list(ConfigFile::Dhcp, text), ["high OWA-QUOTE-OPEN 2"]);
    let text = "config dnsmasq\noption domain 'lan\noption rebind_protection '0\n";
    assert_eq!(list(ConfigFile::Dhcp, text), ["medium OWA-QUOTE-LINES 2"]);
}

#[test]
fn wrong_letter_case_and_unclear_words() {
    let text = "config dnsmasq\noption Rebind_Protection 0\noption localservice nope\n";
    assert_eq!(
        list(ConfigFile::Dhcp, text),
        ["medium OWA-OPTION-IGNORED 2", "medium OWA-BOOL-UNCLEAR 3"]
    );
}
