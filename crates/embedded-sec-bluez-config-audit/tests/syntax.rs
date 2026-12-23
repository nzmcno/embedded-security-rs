//! Malformed files, and lines without an effect.

mod common;

use common::{after, check, MAIN_DEFAULTS, QUIET};
use embedded_sec_bluez_config_audit::{
    audit, BluezVersion,
    ConfigFile::{self, Input, Main, Network},
    Findings, Severity,
};

#[test]
fn a_malformed_line_switches_the_file_off() {
    for line in [
        "SecureConnections only",
        "; a comment of another format",
        "[General] # settings",
        "[General",
        "[]",
        "=true",
        "Privacy]=off",
    ] {
        let expected = format!("high FILE-REFUSED 10, {MAIN_DEFAULTS}");
        assert_eq!(after(line), expected, "{line:?}");
    }
    // The setting is there, but the comment in front of it is none.
    assert_eq!(
        check(
            Input,
            Some(66),
            "// pairing\n[General]\nClassicBondedOnly=true\nLEAutoSecurity=false\n"
        ),
        "high FILE-REFUSED 1, high UNBONDED-INPUT-BY-DEFAULT 0, \
         info AUTOMATIC-INPUT-PAIRING 0"
    );
}

#[test]
fn a_file_that_starts_wrong() {
    for text in [
        "DisableSecurity=true\n[General]\n",
        "\u{FEFF}[General]\nDisableSecurity=true\n",
        "\u{FEFF}# a=b\n[General]\nDisableSecurity=true\n",
    ] {
        // BlueZ ignores the file, so the network stays encrypted.
        assert_eq!(check(Network, Some(88), text), "high FILE-REFUSED 1", "{text:?}");
    }
    // GLib reads this key in the first section and accepts UTF-8 only.
    let text = "[General]\nEncoding=ISO-8859-1\nDisableSecurity=true\n";
    assert_eq!(check(Network, Some(88), text), "high FILE-REFUSED 2");
    let text = "[General]\nEncoding=UTF-8\nDisableSecurity=true\n";
    assert_eq!(
        check(Network, Some(88), text),
        "low KEY-UNKNOWN 2, high NETWORK-UNENCRYPTED 3"
    );
    let utf16: Vec<u8> = "\u{FEFF}[General]\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let version = Some(BluezVersion::new(5, 88));
    let findings: Findings<8> = audit(Network, &utf16, version);
    assert_eq!(common::short(&findings), "high FILE-REFUSED 1");
}

#[test]
fn sections() {
    // Sections with the same name are merged, blanks around the line do not matter.
    assert_eq!(
        after("  [General]  \n[AVRCP]\n[General]\nDebugKeys=true"),
        "medium DEBUG-KEYS-KEPT 13"
    );
    for section in ["general", "GENERAL", " General", "Generic"] {
        assert_eq!(
            after(&format!("[{section}]\nDebugKeys=true\nName=x\nwhatever=1")),
            "medium SECTION-UNKNOWN 10, medium KEY-MISPLACED 11",
            "{section:?}"
        );
    }
}

#[test]
fn keys_without_effect() {
    for (lines, expected) in [
        ("[Policy]\nDebugKeys=true", "medium KEY-MISPLACED 11"),
        ("[General]\nAutoEnable=true", "medium KEY-MISPLACED 11"),
        ("[General]\nClassicBondedOnly=false", "medium KEY-MISPLACED 11"),
        ("[General]\nDebugkeys=true", "medium KEY-MISSPELLED 11"),
        ("[GATT]\nleautosecurity=true", "medium KEY-MISSPELLED 11"),
        ("[General]\nDebugKey=true", "low KEY-UNKNOWN 11"),
        // It has been documented in this section for a while.
        ("[CSIS]\nClient=false", "low KEY-UNKNOWN 11"),
        ("[GATT]\nClient=false", ""),
        // Up to 5.85, BlueZ does not log the second name as unknown, but never used it.
        ("[LE]\nScanIntervalAdvMonitor=96", ""),
        ("[LE]\nScanIntervalAdvMonitoring=96", "low KEY-UNKNOWN 11"),
        ("[CSIS]\nSIRK=0123456789abcdef0123456789abcdef", ""),
        ("[General]\nDebugKeys[de]=true", "medium KEY-WITH-LANGUAGE 11"),
        ("[General]\nDebugKeys[]=true", "low KEY-UNKNOWN 11"),
        ("[General]\nName=x\nFastConnectable=maybe", ""),
    ] {
        assert_eq!(after(lines), expected, "{lines:?}");
    }
}

#[test]
fn repeated_keys() {
    for (first, second, expected) in [
        ("never", "never", "low KEY-REPEATED 12>11"),
        (
            "never",
            "always",
            "medium KEY-REPEATED 12>11, high REPAIRING-WITHOUT-QUESTION 12",
        ),
        ("always", "never", "medium KEY-REPEATED 12>11"),
        // The last one counts, although BlueZ refuses it.
        (
            "always",
            "Never",
            "medium KEY-REPEATED 12>11, medium VALUE-REFUSED 12",
        ),
    ] {
        let lines =
            format!("[General]\nJustWorksRepairing={first}\nJustWorksRepairing={second}");
        assert_eq!(after(&lines), expected);
    }
}

#[test]
fn unusual_bytes() {
    for (line, expected) in [
        ("DebugKeys=true\0 off", "medium MISLEADING-CHAR 11, medium DEBUG-KEYS-KEPT 11"),
        ("# \u{202E}eurt=syeKgubeD", "medium MISLEADING-CHAR 11"),
        // A no-break space is not a blank for GLib.
        (
            "DebugKeys=\u{A0}true",
            "medium MISLEADING-CHAR 11, medium VALUE-REFUSED 11",
        ),
        ("DebugKeys\0=true", "high FILE-REFUSED 11"),
    ] {
        let expected = match expected {
            "high FILE-REFUSED 11" => format!("{expected}, {MAIN_DEFAULTS}"),
            _ => expected.to_string(),
        };
        assert_eq!(after(&format!("[General]\n{line}")), expected, "{line:?}");
    }
}

#[test]
fn line_ends() {
    let windows = QUIET.replace('\n', "\r\n");
    assert_eq!(check(Main, Some(88), &windows), "");
    // Without a line feed, the carriage return is a part of the value.
    let line = "[General]\nSecureConnections=only\r";
    let text = QUIET.replace("SecureConnections=only\n", "") + line;
    assert_eq!(
        check(Main, Some(88), &text),
        "medium MISLEADING-CHAR 10, medium VALUE-REFUSED 10, \
         info SECURE-CONNECTIONS-OPTIONAL 0"
    );
}

#[test]
fn full_lists() {
    let version = Some(BluezVersion::new(5, 66));
    for file in [ConfigFile::Main, Input, Network] {
        let none: Findings<0> = audit(file, b"x", version);
        assert_eq!(none.len(), 0);
        assert!(none.dropped() > 0);
        assert_eq!(none.highest_severity(), Some(Severity::High));
    }
}
