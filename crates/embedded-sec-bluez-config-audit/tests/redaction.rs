//! Nothing of the input may appear in the output.

use embedded_sec_bluez_config_audit::{audit, BluezVersion, ConfigFile, Findings};

/// Values that a file can hold. No part of 8 characters may be repeated.
const VALUES: [&str; 4] = [
    "Zq7Xw9Kv2Lm4",
    "861FAE703ED681F0C50B34155B6434FB",
    "usb:1209:7c31:0d5e",
    "Qxz lounge 7731",
];

/// `%` stands for a value.
const LINES: [&str; 16] = [
    "[General]",
    "Name = %",
    "DeviceID = %",
    "DiscoverableTimeout = %",
    "Privacy = %",
    "JustWorksRepairing = %",
    "KernelExperimental = %,%",
    "ClassicBondedOnly = %",
    "DisableSecurity = %",
    "% = %",
    "%[de] = %",
    "[CSIS]",
    "SIRK = %",
    "Encryption = %",
    "[%]",
    "# %",
];

fn assert_silent(text: &[u8]) {
    for file in [ConfigFile::Main, ConfigFile::Input, ConfigFile::Network] {
        for version in [None, Some(BluezVersion::new(5, 88))] {
            let findings: Findings<128> = audit(file, text, version);
            let mut output = format!("{findings:?}");
            for finding in findings.iter() {
                output += &format!("{finding}\n");
            }
            let output = output.to_ascii_lowercase();
            for value in VALUES {
                let value = value.to_ascii_lowercase();
                for start in 0..=value.len() - 8 {
                    let part = &value[start..start + 8];
                    assert!(!output.contains(part), "{part}");
                }
            }
        }
    }
}

fn with_values(value: &str) -> String {
    LINES.map(|line| line.replace('%', value)).join("\n")
}

#[test]
fn intact_text() {
    for value in VALUES {
        assert_silent(with_values(value).as_bytes());
    }
}

#[test]
fn damaged_text() {
    for value in VALUES {
        for damaged in [
            format!("{value}\0{value}"),
            format!("{value}\n{value}"),
            format!("{value}={value}"),
            format!("[{value}"),
            format!("{value}\\"),
        ] {
            assert_silent(with_values(&damaged).as_bytes());
        }
        let mut bytes = with_values(value).into_bytes();
        for byte in bytes.iter_mut().step_by(13) {
            *byte = 0xFF;
        }
        assert_silent(&bytes);
    }
}

#[test]
fn text_that_ends_early() {
    let text = with_values(VALUES[1]);
    for end in (0..text.len()).step_by(5) {
        assert_silent(&text.as_bytes()[..end]);
    }
}
