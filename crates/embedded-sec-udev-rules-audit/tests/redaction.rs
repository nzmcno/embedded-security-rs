//! Nothing of the input may appear in the output.

use embedded_sec_udev_rules_audit::{audit, audit_files, Findings, RulesFile};

/// Values that a rule can hold. No part of 8 characters may be repeated.
const VALUES: [&str; 4] = [
    "Zq7Xw9Kv2Lm4",
    "861FAE703ED681F0C50B34155B6434FB",
    "/srv/qxz-7731/start",
    "Qxz lounge 7731",
];

/// `@` stands for a value.
const LINES: [&str; 22] = [
    "# @",
    "KERNEL==\"@\", SUBSYSTEM==\"@\", MODE=\"0666\"",
    "KERNEL==\"mem\", MODE=\"@\", OWNER=\"@\", GROUP=\"@\"",
    "SUBSYSTEM==\"block\", GROUP=\"users\", TAG+=\"uaccess\"",
    "ATTR{@}==\"@\", ENV{@}=\"@\"",
    "ENV{PASSWORD}=\"@\", ENV{SYSTEMD_WANTS}=\"@.service\"",
    "RUN+=\"@\"",
    "RUN+=\"/tmp/@ --password @\"",
    "RUN+=\"/bin/sh -c '@ $attr{serial} @'\"",
    "PROGRAM==\"/usr/bin/@ $attr{@}\", SYMLINK+=\"@-%c\"",
    "IMPORT{file}=\"/home/@\"",
    "IMPORT{@}=\"@\"",
    "OPTIONS+=\"@\", OPTIONS+=\"static_node=@\"",
    "ATTR{authorized}=\"@\"",
    "SYSCTL{@}=\"@\", SECLABEL{@}=\"@\"",
    "GOTO=\"@\"",
    "@=\"@\"",
    "@",
    "MODE=\"0666\", @",
    "ENV{a}=e\"\\q@\"",
    "ACTION==\"@\"",
    "LABEL=\"@\"",
];

fn assert_silent(text: &[u8], name: &str) {
    let files = [
        RulesFile::new(name, text),
        RulesFile::new("other.rules", text),
        RulesFile::new("other.rules", text),
    ];
    let one: Findings<256> = audit(text);
    let all: Findings<256> = audit_files(&files);
    let mut output = format!("{one:?}{all:?}{files:?}");
    for finding in one.iter().chain(all.iter()) {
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

fn with_values(value: &str) -> String {
    LINES.map(|line| line.replace('@', value)).join("\n")
}

#[test]
fn intact_text() {
    for value in VALUES {
        let name = format!("{value}.rules");
        assert_silent(with_values(value).as_bytes(), &name);
        assert_silent(with_values(value).as_bytes(), value);
    }
}

#[test]
fn damaged_text() {
    for value in VALUES {
        for damaged in [
            format!("{value}\0{value}"),
            format!("{value}\n{value}"),
            format!("{value}\"{value}"),
            format!("{value}\\"),
            format!("{value}'{value}"),
        ] {
            assert_silent(with_values(&damaged).as_bytes(), "a.rules");
        }
        let mut bytes = with_values(value).into_bytes();
        for byte in bytes.iter_mut().step_by(13) {
            *byte = 0xFF;
        }
        assert_silent(&bytes, "a.rules");
    }
}

#[test]
fn text_that_ends_early() {
    let text = with_values(VALUES[1]);
    for end in (0..text.len()).step_by(7) {
        assert_silent(&text.as_bytes()[..end], "a.rules");
    }
}
