//! How lines are read, and what happens to those that OpenVPN does not accept.

mod common;

use common::{check, client, found, newest, server, CLIENT, SERVER};
use embedded_sec_openvpn_config_audit::{audit, Findings, Version};

#[test]
fn quiet_configurations() {
    assert_eq!(newest(CLIENT), "");
    assert_eq!(newest(SERVER), "");
    assert_eq!(newest(&format!("\u{FEFF}{CLIENT}")), "");
    assert_eq!(newest(&CLIENT.replace('\n', "\r\n")), "");
    assert_eq!(newest(&CLIENT.replace("ca ", "  --ca\t")), "");
}

#[test]
fn spellings() {
    check(
        client,
        &[
            ("cipher none # sound", "high NO-ENCRYPTION 14"),
            ("--cipher 'none'", "high NO-ENCRYPTION 14"),
            ("\"cipher\" \"none\"", "high NO-ENCRYPTION 14"),
            ("; cipher none", ""),
            ("# cipher none", ""),
            ("Cipher none", "medium OPTION-UNKNOWN 14"),
            ("setenv opt cipher none", "high NO-ENCRYPTION 14"),
            ("cipher none \\", "high NO-ENCRYPTION 14"),
            // The line feed is a part of the value.
            ("cipher none\\", "medium NOT-JUDGED 14"),
        ],
    );
}

#[test]
fn lines_that_openvpn_refuses() {
    check(
        client,
        &[
            ("up \"/etc/up.sh", "medium LINE-BROKEN 14"),
            ("up C:\\up.bat", "medium LINE-BROKEN 14"),
            ("verb", "medium OPTION-REFUSED 14"),
            ("verb 3 4", "medium OPTION-REFUSED 14"),
            ("iroute 198.51.100.0", "medium OPTION-REFUSED 14"),
            ("ncp-disable", "medium OPTION-VERSION 14"),
            ("clinet\n--foo", "medium OPTION-UNKNOWN 14*2"),
            ("foo\n\nbar", "medium OPTION-UNKNOWN 14, medium OPTION-UNKNOWN 16"),
            ("setenv opt verb 3", ""),
            ("setenv opt foo", "medium OPTION-UNKNOWN 14"),
            ("setenv opt --verb 3", "medium OPTION-UNKNOWN 14"),
            ("setenv opt", "medium OPTION-REFUSED 14"),
            ("setenv GENERIC_CONFIG", "medium OPTION-REFUSED 14"),
            (
                "ignore-unknown-option foo\nfoo",
                "low IGNORES-UNKNOWN 14, medium OPTION-UNKNOWN 15",
            ),
            ("setenv FORWARD_COMPATIBLE 1", "low IGNORES-UNKNOWN 14"),
            ("setenv FORWARD_COMPATIBLE 0", ""),
        ],
    );
    let long = format!("setenv-safe x {}", "a".repeat(250));
    assert_eq!(client(&long), "medium LINE-BROKEN 14");
}

#[test]
fn parts_that_are_not_evaluated() {
    check(
        client,
        &[
            ("config more.conf", "high INCLUDE 14"),
            ("<dh>\nx\ncipher none", "high BLOCK-OPEN 14"),
            ("genkey", "medium ENDS-AT-ONCE 14"),
            ("verb 3\0x", "medium MISLEADING-CHAR 14"),
            ("verb 3 # \u{202e}", "medium MISLEADING-CHAR 14"),
            ("replay-window 128", "low NOT-JUDGED 14"),
            (
                "plugin a b c d e f g h i j k l m n o p",
                "low NOT-JUDGED 14, low CODE 14",
            ),
        ],
    );
    let utf16: Findings<4> = audit(b"\xFF\xFEc\0", None);
    assert_eq!(found(&utf16), "high UTF16 0");
}

#[test]
fn connections() {
    check(
        client,
        &[
            ("<connection>\nremote b.example.net\n</connection>", ""),
            (
                "<connection>\nremote b.example.net\nverb 3\n</connection>\nverb 7",
                "medium OPTION-REFUSED 16, medium KEYS-IN-LOG 18",
            ),
            (
                "<connection>\nremote b.example.net\n<tls-crypt>\nx\n</tls-crypt>\n</connection>",
                "low SHARED-KEY-IN-TEXT 16",
            ),
            (
                "<connection>\nremote b.example.net\\\n</connection>",
                "medium LINE-BROKEN 15",
            ),
            ("connection x", "medium OPTION-REFUSED 14"),
        ],
    );
}

#[test]
fn roles() {
    let nothing = "high NO-PROTECTION 0, low KEEPS-PRIVILEGES 0";
    for version in [None, Some(Version::V2_4), Some(Version::V2_7)] {
        for text in ["", "remote vpn.example.net\n"] {
            let findings: Findings<8> = audit(text.as_bytes(), version);
            assert_eq!(found(&findings), nothing);
        }
    }
    let unclear = "medium ROLE-UNCLEAR 0, low KEEPS-PRIVILEGES 0";
    assert_eq!(newest("cleint\n"), format!("medium OPTION-UNKNOWN 1, {unclear}"));
    assert_eq!(newest("config a\n"), format!("high INCLUDE 1, {unclear}"));
    check(
        client,
        &[
            ("tls-server", "medium ROLE-UNCLEAR 0"),
            ("duplicate-cn", "medium CONFLICT 14, low DUPLICATE-CN 14"),
            ("verify-client-cert require", ""),
        ],
    );
    check(
        server,
        &[
            ("client", "medium ROLE-UNCLEAR 0"),
            ("nobind", "medium CONFLICT 15"),
            ("mode server", ""),
            ("mode x", "medium OPTION-REFUSED 15"),
        ],
    );
}

#[test]
fn replaced_lines_are_still_judged() {
    assert_eq!(
        client("cipher none\ncipher AES-256-GCM"),
        "low REPLACED 14>15, high NO-ENCRYPTION 14"
    );
    assert_eq!(
        client("remote-cert-tls client"),
        "low REPLACED 9>14, high WRONG-PEER-KIND 14"
    );
}
