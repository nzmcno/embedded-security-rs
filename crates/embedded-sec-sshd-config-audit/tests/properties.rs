//! Properties over arbitrary input.

use embedded_sec_sshd_config_audit::{audit, Findings, Input, OpenSshVersion, Severity};
use proptest::prelude::*;

fn check(text: &[u8], version: Option<OpenSshVersion>) {
    let lines = text.split(|byte| *byte == b'\n').count();
    for input in [Input::File, Input::Effective] {
        let all: Findings<512> = audit(text, input, version);
        for finding in all.iter() {
            for line in [finding.line, finding.related].into_iter().flatten() {
                assert!((1..=lines).contains(&(line as usize)));
            }
            assert!(finding.count >= 1);
            assert!(finding.kind.code().starts_with("SSHD-"));
        }
        let few: Findings<2> = audit(text, input, version);
        assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
        assert_eq!(few.highest_severity(), all.highest_severity());
        let none: Findings<0> = audit(text, input, version);
        assert_eq!(none.highest_severity(), all.highest_severity());
    }
}

fn any_version() -> impl Strategy<Value = Option<OpenSshVersion>> {
    prop::option::of((5..12u8, 0..10u8))
        .prop_map(|version| version.map(|(major, minor)| OpenSshVersion::new(major, minor)))
}

/// A line that is often valid.
fn line() -> impl Strategy<Value = String> {
    let keyword = prop::sample::select(vec![
        "PermitRootLogin",
        "PasswordAuthentication",
        "KbdInteractiveAuthentication",
        "ChallengeResponseAuthentication",
        "UsePAM",
        "PermitEmptyPasswords",
        "PubkeyAuthentication",
        "AuthenticationMethods",
        "HostbasedAuthentication",
        "IgnoreRhosts",
        "PermitUserEnvironment",
        "AuthorizedKeysFile",
        "AllowUsers",
        "DenyUsers",
        "X11Forwarding",
        "AllowTcpForwarding",
        "GatewayPorts",
        "DisableForwarding",
        "Port",
        "ListenAddress",
        "MaxAuthTries",
        "LoginGraceTime",
        "LogLevel",
        "Ciphers",
        "PubkeyAcceptedAlgorithms",
        "Include",
        "Subsystem",
        "Match",
        "Match",
        "Other",
    ]);
    let value = prop_oneof![
        8 => prop::sample::select(vec![
            "", "yes", "no", "none", "any", "all", "without-password", "0", "3", "22", "2m30",
            "User a", "User=a,b Address 192.0.2.0/24", "version x", "publickey,password",
            "password publickey", "*", "!a", "a,b", "0.0.0.0", "[::]:22", "192.0.2.1:22", "QUIET",
            "+3des-cbc", "-ssh-rsa*", "^a,,b", "/keys", "\"a", "'a b' # c", "local", "%u/%%",
        ])
        .prop_map(String::from),
        1 => any::<String>(),
    ];
    prop_oneof![
        9 => (keyword, value).prop_map(|(keyword, value)| format!("{keyword} {value}")),
        1 => any::<String>(),
    ]
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        text in prop::collection::vec(any::<u8>(), 0..600),
        version in any_version(),
    ) {
        check(&text, version);
    }

    #[test]
    fn arbitrary_lines_never_panic(
        lines in prop::collection::vec(line(), 0..40),
        version in any_version(),
    ) {
        check(lines.join("\n").as_bytes(), version);
    }

    /// Names and addresses influence nothing.
    #[test]
    fn output_does_not_depend_on_names(user in "[a-z]{1,40}", last in 1..255u8) {
        let text = |user: &str, last: u8| format!(
            "AllowUsers {user}@198.51.100.{last}\nMatch User {user}\nPasswordAuthentication yes\n"
        );
        let results: [Findings<32>; 2] = [text("x", 1), text(&user, last)]
            .map(|text| audit(text.as_bytes(), Input::File, None));
        prop_assert_eq!(&results[0], &results[1]);
    }

    /// Whatever stands around it, root with a password is not overlooked if
    /// `Match all` at the end sets it for every connection.
    #[test]
    fn root_with_a_password_is_always_high(lines in prop::collection::vec(line(), 0..20)) {
        // Within `Match all` the first value counts, so the last one must be the
        // only block of this kind.
        prop_assume!(lines.iter().all(|line| !line.to_ascii_lowercase().contains("match")));
        let text = format!(
            "{}\nMatch all\nPermitRootLogin yes\nPasswordAuthentication yes\n\
             AuthenticationMethods any\n",
            lines.join("\n")
        );
        let version = Some(OpenSshVersion::NEWEST_COMPARED);
        let findings: Findings<8> = audit(text.as_bytes(), Input::File, version);
        prop_assert_eq!(findings.highest_severity(), Some(Severity::High));
    }
}
