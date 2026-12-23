//! Properties over arbitrary input.

mod common;

use common::{found, ACL, BASE, VERSIONS};
use embedded_sec_mosquitto_config_audit::{audit, FindingKind, Source, Version};
use proptest::prelude::*;

fn check_texts(config: &[u8], acl: Option<&[u8]>) {
    let count = |text: &[u8]| text.split(|byte| *byte == b'\n').count();
    for version in VERSIONS {
        let all = audit::<4, 512>(config, acl, version);
        for finding in all.iter() {
            let lines = match finding.location.source() {
                Source::Config => count(config),
                Source::Acl => count(acl.unwrap_or_default()),
            };
            assert!(finding.location.line().unwrap_or(1) as usize <= lines);
            assert!(finding.count >= 1);
            assert!(finding.kind.code().starts_with("MOSQ-"));
        }
        let few = audit::<4, 2>(config, acl, version);
        assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
        assert_eq!(few.highest_severity(), all.highest_severity());
        let _ = audit::<0, 0>(config, acl, version);
        let _ = audit::<1, 1>(config, acl, version);
    }
}

/// A line of the configuration that is often valid.
fn config_line() -> impl Strategy<Value = String> {
    let name = prop::sample::select(vec![
        "listener",
        "port",
        "bind_address",
        "protocol",
        "certfile",
        "keyfile",
        "cafile",
        "require_certificate",
        "use_identity_as_username",
        "tls_version",
        "psk_hint",
        "psk_file",
        "max_connections",
        "max_packet_size",
        "per_listener_settings",
        "listener_allow_anonymous",
        "allow_anonymous",
        "password_file",
        "acl_file",
        "plugin",
        "plugin_load",
        "plugin_use",
        "plugin_opt_acl_file",
        "connection",
        "address",
        "topic",
        "bridge_cafile",
        "bridge_insecure",
        "bridge_psk",
        "remote_password",
        "include_dir",
        "other",
    ]);
    let value = prop_oneof![
        prop::sample::select(vec![
            "", "true", "false", "1", "0", "-1", "1883", "1883 127.0.0.1", "0 /run/a.sock",
            "65536", "websockets", "http_api", "tlsv1.1", "192.0.2.1:8883", "# in",
            "# both 0 \"\" a/", "\"a b\" out", "$CONTROL/# in", "/etc/a", "# a",
        ])
        .prop_map(String::from),
        any::<String>(),
    ];
    prop_oneof![
        8 => (name, value).prop_map(|(name, value)| format!("{name} {value}")),
        1 => any::<String>(),
    ]
}

/// A line of the ACL file that is often valid.
fn acl_line() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => "(topic|pattern) (read |write |readwrite |deny )?[a%uc+#$/]{0,6}",
        1 => Just(String::from("user a")),
        1 => any::<String>(),
    ]
}

/// One of the levels that the filters below are made of.
fn level() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec!["+", "a", "b", ""])
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        config in prop::collection::vec(any::<u8>(), 0..400),
        acl in prop::option::of(prop::collection::vec(any::<u8>(), 0..200)),
    ) {
        check_texts(&config, acl.as_deref());
    }

    #[test]
    fn arbitrary_lines_never_panic(
        config in prop::collection::vec(config_line(), 0..30),
        acl in prop::option::of(prop::collection::vec(acl_line(), 0..10)),
    ) {
        let acl = acl.map(|lines| lines.join("\n"));
        check_texts(config.join("\n").as_bytes(), acl.as_ref().map(String::as_bytes));
    }

    /// The text of a password changes nothing in the result.
    #[test]
    fn output_does_not_depend_on_a_password(
        password in "[!-~]{1,40}",
        other in "[!-~]{1,40}",
    ) {
        let config = |password: &str| {
            format!("{BASE}connection a\naddress 192.0.2.1\ntopic a\nremote_password {password}\n")
        };
        let first = found(&config(&password), Some(ACL), Version::V2_0);
        prop_assert_eq!(&first, &found(&config(&other), Some(ACL), Version::V2_0));
        prop_assert_eq!(first, ["low MOSQ-BRIDGE-SECRET 12", "medium MOSQ-BRIDGE-PLAIN 9"]);
    }

    /// A filter counts as covering everything exactly if it has a wildcard and if a
    /// topic without any of its letters matches it.
    #[test]
    fn broad_filters_match_foreign_topics(levels in prop::collection::vec(level(), 1..5)) {
        let filter = levels.join("/");
        prop_assume!(!filter.is_empty());
        let topic = levels
            .iter()
            .map(|level| if level.is_empty() { "" } else { "z" })
            .collect::<Vec<_>>();
        let matches = levels
            .iter()
            .zip(&topic)
            .all(|(level, part)| *level == "+" || level == part);
        let is_broad = matches && levels.contains(&"+");

        let acl = format!("user a\ntopic write {filter}\n");
        let findings = audit::<1, 8>(BASE.as_bytes(), Some(acl.as_bytes()), Version::V2_0);
        prop_assert_eq!(findings.contains(FindingKind::AclAllTopics), is_broad);
    }
}
