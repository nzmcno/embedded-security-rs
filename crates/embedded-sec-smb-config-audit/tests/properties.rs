//! Properties over arbitrary input.

mod common;

use common::{list, policy, POLICY, QUIET, SHARE};
use embedded_sec_smb_config_audit::{audit, FindingKind, Policy, Program, Severity, Version};
use proptest::prelude::*;

fn check_text(text: &[u8]) {
    let named = |program| Policy::new(program, &["wan0", "ppp*", "192.0.2.1"], &["br-lan"]);
    for policy in [
        named(Program::Samba(None)),
        named(Program::Samba(Some(Version::new(4, 25, 0)))).with_firewall(),
        Policy::new(Program::Ksmbd(None), &[], &[]),
        named(Program::Ksmbd(Some(Version::new(3, 5, 8)))),
    ] {
        let all = audit::<1024>(text, &policy);
        let lines = text.split(|byte| *byte == b'\n').count();
        for finding in all.iter() {
            assert!(finding.count >= 1);
            for line in [finding.line, finding.share, finding.related]
                .into_iter()
                .flatten()
            {
                assert!((1..=lines).contains(&(line as usize)));
            }
        }
        let few = audit::<2>(text, &policy);
        assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
        assert_eq!(few.highest_severity(), all.highest_severity());
        let _ = audit::<0>(text, &policy);
    }
}

/// A line that is often valid.
fn line() -> impl Strategy<Value = String> {
    let name = prop::sample::select(vec![
        "server min protocol",
        "server max protocol",
        "ntlm auth",
        "server signing",
        "smb encrypt",
        "smb3 encryption",
        "interfaces",
        "bind interfaces only",
        "hosts allow",
        "hosts deny",
        "smb ports",
        "map to guest",
        "guest ok",
        "guest account",
        "read only",
        "writable",
        "write ok",
        "valid users",
        "path",
        "root directory",
        "wide links",
        "create mask",
        "passdb backend",
        "root preexec",
        "print command",
        "include",
        "Public",
        "a:b",
        "other",
    ]);
    let value = prop_oneof![
        prop::sample::select(vec![
            "", "yes", "no", "0", "0777", "NT1", "SMB3", "mandatory", "bad user", "root", "%U",
            "nobody, \"a b\"", "/", "/etc/..", "/tmp/%m", "lo wan0", "\"wan0;speed=1\"",
            "192.0.2.1/24", "ALL EXCEPT 10.", "::/0", "445 +quic", "ldapsam:ldap://a", "x # y",
            "x \\", "\"",
        ])
        .prop_map(String::from),
        any::<String>(),
    ];
    let section = prop::sample::select(vec!["global", "homes", "printers", "a", "A ", "b", ""]);
    prop_oneof![
        8 => (name, value).prop_map(|(name, value)| format!("{name} = {value}")),
        2 => section.prop_map(|name| format!("[{name}]")),
        1 => any::<String>(),
    ]
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(text in prop::collection::vec(any::<u8>(), 0..600)) {
        check_text(&text);
    }

    #[test]
    fn arbitrary_lines_never_panic(lines in prop::collection::vec(line(), 0..60)) {
        check_text(lines.join("\n").as_bytes());
    }

    /// Another name for the outside interface or for the share changes nothing.
    #[test]
    fn output_does_not_depend_on_names(name in "x[a-z0-9]{0,14}") {
        let result = |name: &str| {
            let text = format!(
                "[global]\ninterfaces = {name}\nbind interfaces only = yes\n[{name}]\n"
            );
            let program = Program::Samba(None);
            list(&text, &Policy::new(program, &[name], &["br-lan"]))
        };
        prop_assert_eq!(result(&name), result("wan0"));
    }

    /// Letter case and blanks in a name hide nothing from Samba.
    #[test]
    fn spelling_of_a_name_does_not_matter(
        upper in prop::collection::vec(any::<bool>(), 19),
        blanks in prop::collection::vec(0_usize..3, 19),
    ) {
        let mut name = String::new();
        for ((letter, upper), blanks) in "server min protocol".chars().zip(upper).zip(blanks) {
            name.push(if upper { letter.to_ascii_uppercase() } else { letter });
            name += &" ".repeat(blanks);
        }
        let text = format!("[global]\n{QUIET}{name} = NT1\n{SHARE}");
        prop_assert_eq!(list(&text, &POLICY), ["high SMB-SMB1 7"]);
    }

    /// Whatever a version gives as a finding, a missing version gives, too.
    #[test]
    fn unknown_version_is_never_better(minor in 0_u8..=25, patch in 0_u8..=20) {
        let text = format!("[global]\nmap to guest = bad user\n{SHARE}guest ok = yes\n");
        let known = policy(Program::Samba(Some(Version::new(4, minor, patch))));
        let unknown = audit::<64>(text.as_bytes(), &policy(Program::Samba(None)));
        for finding in audit::<64>(text.as_bytes(), &known).iter() {
            prop_assert_eq!(unknown.contains(finding.kind), Some(true));
        }
        prop_assert_eq!(unknown.contains(FindingKind::Smb1Default), Some(true));
        prop_assert_eq!(unknown.highest_severity(), Some(Severity::High));
    }
}
