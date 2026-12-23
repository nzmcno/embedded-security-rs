//! Properties over arbitrary input.

mod common;

use common::{list, POLICY};
use embedded_sec_sudoers_audit::{
    audit_doas, audit_sudoers, File, Findings, Policy, Program, Severity, Version,
};
use proptest::prelude::*;

fn check_places(findings: &Findings<512>, texts: &[&[u8]]) {
    for finding in findings.iter() {
        assert!(finding.count >= 1);
        for place in [finding.place, finding.related].into_iter().flatten() {
            let lines = texts[place.file].split(|&byte| byte == b'\n').count();
            assert!((1..=lines).contains(&(place.line as usize)));
        }
    }
}

fn check_texts(first: &[u8], second: &[u8]) {
    let texts = [first, second];
    let files = [File::new("/etc/sudoers", first), File::new("/etc/d/a", second)];
    for policy in [
        Policy::new(Program::Unknown),
        Policy::new(Program::SudoRs).with_all_files(),
        Policy::new(Program::Sudo(Version::new(1, 9, 17, 2)))
            .with_administrators(&["a"])
            .with_shared_groups(&["b"]),
    ] {
        let all = audit_sudoers::<512>(&files, &policy);
        check_places(&all, &texts);
        let few = audit_sudoers::<2>(&files, &policy);
        assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
        assert_eq!(few.highest_severity(), all.highest_severity());

        let all = audit_doas::<512>(first, &policy);
        check_places(&all, &texts);
        let none = audit_doas::<0>(first, &policy);
        assert_eq!(none.dropped(), all.len() + all.dropped());
        assert_eq!(none.highest_severity(), all.highest_severity());
    }
}

/// A line that is often valid.
fn line() -> impl Strategy<Value = String> {
    let part = prop::sample::select(vec![
        "a", "%b", "#0", "ALL", "ALL=", "=", "(ALL:ALL)", "(", ")", "()", "(a, !root)", "NOPASSWD:",
        "PASSWD:", "SETENV:", "CWD=*", "CHROOT=/tmp", ",", ":", "!", "/bin/su", "/usr/bin/vi *",
        "/bin/", "/opt/a \"\"", "sudoedit /etc/*", "^/a$", "sha224:ab", "A", "B", "\\\n", "\"",
        "#", "\0", "\\", "User_Alias A =", "Cmnd_Alias B =", "Host_Alias", "Defaults",
        "Defaults:a", "Defaults!B", "!authenticate", "env_keep+=ENV", "timestamp_timeout=-1",
        "@include /etc/d/a", "#includedir /etc/d", "permit", "deny", "nopass", "keepenv",
        "setenv {", "}", "cmd", "args", "as root",
    ]);
    prop::collection::vec(prop_oneof![9 => part.prop_map(String::from), 1 => any::<String>()], 0..8)
        .prop_map(|parts| parts.join(" "))
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        first in prop::collection::vec(any::<u8>(), 0..400),
        second in prop::collection::vec(any::<u8>(), 0..100),
    ) {
        check_texts(&first, &second);
    }

    #[test]
    fn arbitrary_lines_never_panic(
        first in prop::collection::vec(line(), 0..30),
        second in prop::collection::vec(line(), 0..10),
    ) {
        check_texts(first.join("\n").as_bytes(), second.join("\n").as_bytes());
    }

    /// Another name changes nothing in the result.
    #[test]
    fn output_does_not_depend_on_names(name in "x[a-z0-9]{0,14}") {
        let result = |name: &str| {
            let text = format!("{name} ALL = NOPASSWD: /usr/bin/vi /srv/{name}, !/bin/su {name}\n");
            list(&[("/etc/sudoers", text.as_str())], &POLICY)
        };
        prop_assert_eq!(result(&name), result("x"));
    }

    /// Full rights without a password are never silent, whatever leads to them.
    #[test]
    fn full_rights_are_reported(
        user in "x[a-z]{0,8}",
        command in prop::sample::select(vec![
            "ALL", "/bin/", "/bin/sh", "/usr/bin/vi", "/bin/*", "/tmp/a", "sudoedit", "/bin/cp",
        ]),
        is_alias in any::<bool>(),
        before in prop::sample::select(vec!["", "/sbin/reboot, ", "!/bin/ls, "]),
    ) {
        let text = if is_alias {
            format!("{user} ALL = NOPASSWD: {before}C\nCmnd_Alias C = {command}\n")
        } else {
            format!("{user} ALL = NOPASSWD: {before}{command}\n")
        };
        let files = [File::new("/etc/sudoers", text.as_bytes())];
        let findings = audit_sudoers::<16>(&files, &POLICY);
        let is_reported = findings.iter().any(|finding| {
            finding.severity == Severity::High && finding.place.is_some_and(|place| place.line == 1)
        });
        prop_assert!(is_reported);
    }
}
