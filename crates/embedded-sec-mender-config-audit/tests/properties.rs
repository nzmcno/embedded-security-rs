//! Properties over arbitrary input.

use embedded_sec_mender_config_audit::{
    audit_client, audit_connect, File, FindingKind, Findings, Severity, Source, Version,
};
use proptest::prelude::*;

/// Compares the results for several capacities.
fn check<const N: usize>(texts: [&[u8]; 2], all: &Findings<512>, few: &Findings<N>) {
    let lines = texts.map(|text| text.split(|byte| *byte == b'\n').count());
    for finding in all.iter() {
        let last = match finding.file {
            Some(File::Main) => lines[0],
            Some(File::Fallback) => lines[1],
            None => 0,
        };
        for line in [finding.line, finding.related].into_iter().flatten() {
            assert!((1..=last).contains(&(line as usize)));
        }
        assert!(finding.count >= 1);
        assert!(finding.kind.code().starts_with("MENDER-"));
    }
    assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
    assert_eq!(few.highest_severity(), all.highest_severity());
}

fn check_both(main: &[u8], fallback: &[u8], version: Option<Version>) {
    let texts = [main, fallback];
    let [main, fallback] = texts.map(Source::Text);
    let client = audit_client(main, fallback, version);
    check(texts, &client, &audit_client::<2>(main, fallback, version));
    check(texts, &client, &audit_client::<0>(main, fallback, version));
    let connect = audit_connect(main, fallback, version);
    check(texts, &connect, &audit_connect::<2>(main, fallback, version));
    check(texts, &connect, &audit_connect::<0>(main, fallback, version));
}

fn any_version() -> impl Strategy<Value = Option<Version>> {
    prop::option::of((0..7u8, 0..6u8, 0..6u8))
        .prop_map(|version| version.map(|(major, minor, patch)| Version::new(major, minor, patch)))
}

fn name() -> impl Strategy<Value = String> {
    let known = prop::sample::select(vec![
        "ArtifactVerifyKey", "ArtifactVerifyKeys", "ServerURL", "Servers", "SkipVerify",
        "TenantToken", "HttpsClient", "Certificate", "Key", "Security", "AuthPrivateKey",
        "ServerCertificate", "UpdatePollIntervalSeconds", "DaemonLogLevel", "DeviceTier", "DBus",
        "Enabled", "User", "Terminal", "Disable", "Sessions", "StopExpired", "ExpireAfter",
        "Limits", "FileTransfer", "Chroot", "MaxFileSize", "PortForward", "Counters", "OwnerGet",
        "skipverify", r"\u0053erverURL", "\u{17F}ervers", "other",
    ]);
    prop_oneof![9 => known.prop_map(String::from), 1 => "[a-z \u{E9}]{0,9}"]
}

/// A JSON value, with objects and lists inside of each other.
fn value() -> impl Strategy<Value = String> {
    let leaf = prop_oneof![
        4 => prop::sample::select(vec![
            "null", "true", "false", "0", "-1", "5", "1.5", "1e400", "99999999999999999999",
            "\"\"", "\"/tmp/x\"", "\"/etc/x\"", "\"root\"", "\"http://a\"", "\"https://a\"",
            "\"a.b.c\"", r#""\ud83d\ude00""#, r#""\ud83d""#, "nul", "\"",
        ])
        .prop_map(String::from),
        1 => any::<i64>().prop_map(|number| number.to_string()),
    ];
    leaf.prop_recursive(5, 40, 6, |inner| {
        let member = (name(), inner.clone())
            .prop_map(|(name, value)| format!("\"{name}\": {value}"));
        prop_oneof![
            3 => prop::collection::vec(member, 0..6)
                .prop_map(|members| format!("{{{}}}", members.join(",\n"))),
            1 => prop::collection::vec(inner, 0..4)
                .prop_map(|values| format!("[{}]", values.join(", "))),
        ]
    })
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        main in prop::collection::vec(any::<u8>(), 0..400),
        fallback in prop::collection::vec(any::<u8>(), 0..400),
        version in any_version(),
    ) {
        check_both(&main, &fallback, version);
    }

    #[test]
    fn arbitrary_values_never_panic(
        main in value(),
        fallback in value(),
        version in any_version(),
    ) {
        check_both(main.as_bytes(), fallback.as_bytes(), version);
    }

    /// The host has no influence on the output, unless it is one of the names
    /// that are reserved or belong to the device.
    #[test]
    fn output_does_not_depend_on_names(host in "[a-z]{1,40}", path in "[a-z]{7,40}") {
        let text = |host: &str, path: &str| format!(
            "{{\"ServerURL\": \"http://{host}.internal\", \"ArtifactVerifyKey\": \"/{path}/x\"}}"
        );
        let results: [Findings<32>; 2] = [text("a", "abcdefg"), text(&host, &path)]
            .map(|text| audit_client(Source::Text(text.as_bytes()), Source::Absent, None));
        prop_assert_eq!(&results[0], &results[1]);
    }

    /// Whatever stands before it, a last `SkipVerify` that is on is seen.
    #[test]
    fn a_switched_off_check_is_never_overlooked(
        members in prop::collection::vec((name(), 0..100i32), 0..10),
        fallback in value(),
        version in any_version(),
    ) {
        let mut text = String::from("{");
        for (name, number) in members {
            text += &format!("\"{name}\": {number},\n");
        }
        text += "\"SkipVerify\": true}";
        let main = Source::Text(text.as_bytes());
        let fallback = Source::Text(fallback.as_bytes());
        let findings: Findings<256> = audit_client(main, fallback, version);
        prop_assert!(findings.contains(FindingKind::CertNotChecked));
        prop_assert_eq!(findings.highest_severity(), Some(Severity::High));
    }
}
