//! Properties that hold for every text.

mod common;

use common::found;
use embedded_sec_openvpn_config_audit::{audit, FindingKind, Findings, Severity, Version};
use proptest::prelude::*;

/// Words that lead deep into the crate. `%` is replaced by a name.
static WORDS: [&str; 48] = [
    "client", "server", "mode", "tls-client", "tls-server", "secret", "remote", "cipher",
    "data-ciphers", "none", "BF-CBC", "AES-256-GCM:?none", "auth", "comp-lzo", "compat-mode",
    "2.3.6", "tls-auth", "tls-crypt", "tls-version-min", "1.0", "remote-cert-tls",
    "verify-x509-name", "name-prefix", "verify-client-cert", "auth-user-pass", "http-proxy",
    "8080", "push", "\"redirect-gateway def1\"", "setenv", "opt", "--verb", "7",
    "script-security", "2", "up", "management", "127.0.0.1", "unix", "user", "root", "config",
    "<connection>", "</connection>", "<key>", "</key>", "%", "#",
];

prop_compose! {
    fn lines()(lines in prop::collection::vec(
        prop::collection::vec(prop::sample::select(&WORDS[..]), 1..5),
        0..16,
    )) -> String {
        lines.iter().map(|words| words.join(" ") + "\n").collect()
    }
}

fn version() -> impl Strategy<Value = Option<Version>> {
    prop_oneof![
        Just(None),
        Just(Some(Version::V2_4)),
        Just(Some(Version::V2_5)),
        Just(Some(Version::V2_6)),
        Just(Some(Version::V2_7)),
    ]
}

proptest! {
    #[test]
    fn any_bytes(text in prop::collection::vec(any::<u8>(), 0..400), version in version()) {
        check(&text, version);
    }

    #[test]
    fn likely_lines(text in lines(), version in version()) {
        check(text.as_bytes(), version);
    }

    #[test]
    fn names_do_not_matter(text in lines()) {
        let with = |name: &str| {
            let findings: Findings<512> = audit(text.replace('%', name).as_bytes(), None);
            found(&findings)
        };
        prop_assert_eq!(with("zulu1"), with("omega"));
    }

    #[test]
    fn missing_encryption_is_always_reported(text in lines(), version in version()) {
        let text = format!("cipher none\n{text}");
        let findings: Findings<512> = audit(text.as_bytes(), version);
        // Outside of the macro, which may read the braces as a format string.
        let reported = findings.iter().any(|finding| {
            finding.kind == FindingKind::NoEncryption
                && finding.severity == Severity::High
                && finding.line == Some(1)
        });
        prop_assert!(reported);
    }
}

fn check(text: &[u8], version: Option<Version>) {
    let all: Findings<512> = audit(text, version);
    let last = text.split(|byte| *byte == b'\n').count();
    for finding in all.iter() {
        for line in [finding.line, finding.related].into_iter().flatten() {
            assert!((1..=last).contains(&(line as usize)));
        }
        assert!(finding.count >= 1);
        assert_ne!(finding.line, finding.related.or(Some(0)));
        assert_eq!(all.contains(finding.kind), Some(true));
    }
    let two: Findings<2> = audit(text, version);
    let none: Findings<0> = audit(text, version);
    let count = all.len() + all.dropped();
    assert_eq!(two.len() + two.dropped(), count);
    assert_eq!((none.len(), none.dropped()), (0, count));
    assert_eq!(two.highest_severity(), all.highest_severity());
    assert_eq!(none.highest_severity(), all.highest_severity());
    assert!(two.iter().eq(all.iter().take(2)));
}
