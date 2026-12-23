//! Listeners, TLS, logins, plugins and limits.

mod common;

use common::{check, found, ACL, BASE, VERSIONS};
use embedded_sec_mosquitto_config_audit::{audit, FindingKind, Severity, Version};

#[test]
fn an_empty_file() {
    check(
        "",
        None,
        Version::V1_6,
        &[
            "medium MOSQ-LISTENER-MISSING 0",
            "medium MOSQ-LISTENER-PLAIN 0",
            "high MOSQ-ANONYMOUS 0",
            "high MOSQ-NAMES-UNCHECKED 0",
            "medium MOSQ-ACL-NONE 0",
            "info MOSQ-LIMIT-CONNECTIONS 0",
            "info MOSQ-LIMIT-MESSAGE 0",
        ],
    );
    let local = [
        "info MOSQ-LOCAL-ONLY 0",
        "low MOSQ-ANONYMOUS 0",
        "low MOSQ-NAMES-UNCHECKED 0",
        "low MOSQ-ACL-NONE 0",
        "info MOSQ-LIMIT-MESSAGE 0",
    ];
    check("", None, Version::V2_0, &local);
    check("", None, Version::V2_1, &local[..4]);
    check(
        "",
        None,
        Version::Unknown,
        &[
            "medium MOSQ-LISTENER-MISSING 0",
            "medium MOSQ-LISTENER-PLAIN 0",
            "high MOSQ-LOGIN-UNCLEAR 0",
            "medium MOSQ-ACL-NONE 0",
            "info MOSQ-LIMIT-CONNECTIONS 0",
            "info MOSQ-LIMIT-MESSAGE 0",
        ],
    );
}

#[test]
fn options_without_a_listener_are_lost() {
    let config = "certfile /c\nkeyfile /k\nallow_anonymous false\npassword_file /p\n";
    check(
        config,
        None,
        Version::V2_1,
        &[
            "info MOSQ-OPTION-DEPRECATED 4",
            "info MOSQ-LOCAL-ONLY 0",
            "medium MOSQ-OPTION-NO-LISTENER 1",
            "low MOSQ-ACL-NONE 0",
        ],
    );
    check(
        config,
        None,
        Version::V2_0,
        &[
            "info MOSQ-LOCAL-ONLY 0",
            "medium MOSQ-OPTION-NO-LISTENER 1",
            "low MOSQ-LOGIN-UNCLEAR 0",
            "low MOSQ-ACL-NONE 0",
            "info MOSQ-LIMIT-MESSAGE 0",
        ],
    );
    // For 1.6 they apply to the listener that it opens.
    let found = found(config, None, Version::V1_6);
    assert!(!found.iter().any(|line| line.contains("NO-LISTENER")));
    assert!(found.contains(&"medium MOSQ-TLS-INCOMPLETE 0".to_string()));
}

#[test]
fn options_before_the_first_listener_open_another_one() {
    let tls = "listener 8883\ncertfile /c\nkeyfile /k\nallow_anonymous false\npassword_file /p\n";
    check(
        &format!("max_connections 10\n{tls}"),
        None,
        Version::V2_1,
        &[
            "info MOSQ-OPTION-DEPRECATED 6",
            "medium MOSQ-LISTENER-IMPLICIT 1",
            "medium MOSQ-LISTENER-PLAIN 1",
            "medium MOSQ-ACL-NONE 1",
            "info MOSQ-LIMIT-CONNECTIONS 2",
        ],
    );
    // Before 2.1, a value equal to the default does not count.
    check(
        &format!("max_connections -1\n{tls}"),
        None,
        Version::V2_0,
        &[
            "medium MOSQ-OPTION-NO-LISTENER 1",
            "medium MOSQ-ACL-NONE 2",
            "info MOSQ-LIMIT-CONNECTIONS 2",
            "info MOSQ-LIMIT-MESSAGE 0",
        ],
    );
}

#[test]
fn cafile_before_the_first_listener() {
    let config = "cafile /ca
listener 1883 127.0.0.1
allow_anonymous false
password_file /p
acl_file /a
";
    check(
        config,
        None,
        Version::V2_1,
        &[
            "medium MOSQ-OPTION-MISPLACED 1",
            "info MOSQ-OPTION-DEPRECATED 4",
            "info MOSQ-OPTION-DEPRECATED 5",
            "medium MOSQ-ACL-NOT-SUPPLIED 5",
        ],
    );
    check(
        config,
        None,
        Version::V2_0,
        &[
            "medium MOSQ-LISTENER-IMPLICIT 1",
            "medium MOSQ-TLS-INCOMPLETE 1",
            "medium MOSQ-ACL-NOT-SUPPLIED 5",
            "info MOSQ-LIMIT-CONNECTIONS 1",
            "info MOSQ-LIMIT-MESSAGE 0",
        ],
    );
}

#[test]
fn options_after_port_belong_to_different_listeners() {
    let config = "listener 1883 127.0.0.1
port 8883
certfile /c
keyfile /k
max_connections 5
allow_anonymous false
password_file /p
acl_file /a
";
    check(
        config,
        Some(ACL),
        Version::V2_1,
        &[
            "info MOSQ-OPTION-DEPRECATED 2",
            "info MOSQ-OPTION-DEPRECATED 7",
            "info MOSQ-OPTION-DEPRECATED 8",
        ],
    );
    check(
        config,
        Some(ACL),
        Version::V2_0,
        &[
            "medium MOSQ-LISTENER-PLAIN 2",
            "info MOSQ-LIMIT-CONNECTIONS 2",
            "info MOSQ-LIMIT-MESSAGE 0",
        ],
    );
}

#[test]
fn a_bridge_between_the_options_of_a_listener() {
    let config = BASE.replace(
        "certfile",
        "connection a\naddress 192.0.2.1\nbridge_cafile /ca\ntopic a/# out\ncertfile",
    );
    check(&config, Some(ACL), Version::V2_0, &[]);
}

#[test]
fn addresses_of_a_listener() {
    let rest = "\nmax_connections 5\nmax_packet_size 100\nallow_anonymous false
password_file /p\nacl_file /a\n";
    for (listener, expected) in [
        ("listener 1883 127.0.0.1", None),
        ("listener 1883  ::1  # comment", None),
        ("listener 0 /run/mosquitto.sock", None),
        ("port 1883\nbind_address localhost", None),
        ("listener 1883", Some("medium MOSQ-LISTENER-PLAIN 1")),
        ("listener 1883 0.0.0.0", Some("medium MOSQ-LISTENER-PLAIN 1")),
        ("listener 1883 192.0.2.1", Some("medium MOSQ-LISTENER-PLAIN 1")),
        ("listener 1883 # 127.0.0.1", Some("medium MOSQ-LISTENER-PLAIN 1")),
        ("port 1883", Some("medium MOSQ-LISTENER-PLAIN 1")),
    ] {
        let expected: Vec<&str> = expected.into_iter().collect();
        let config = format!("{listener}{rest}");
        check(&config, Some(ACL), Version::V2_0, &expected);
    }
    for port in ["65536", "-1", "1883/tcp", "0"] {
        for name in ["listener", "port"] {
            let config = format!("{name} {port}{rest}");
            let expected = ["medium MOSQ-VALUE-MALFORMED 1", "medium MOSQ-LISTENER-PLAIN 1"];
            check(&config, Some(ACL), Version::V2_0, &expected);
        }
    }
}

#[test]
fn mount_point_needs_a_listener_line() {
    let misplaced = "medium MOSQ-OPTION-MISPLACED 2".to_string();
    for version in VERSIONS {
        let after_port = found("port 1883\nmount_point a/\n", None, version);
        assert_eq!(after_port.contains(&misplaced), version != Version::V2_1);
        let after_listener = found("listener 1883\nmount_point a/\n", None, version);
        assert!(!after_listener.contains(&misplaced));
    }
}

/// Audits a listener with a password file, an ACL and more lines, from line 7 on.
fn check_tls(version: Version, more: &str, expected: &[&str]) {
    let config = format!(
        "listener 8883\nmax_connections 5\nmax_packet_size 100\nallow_anonymous false
password_file /p\nacl_file /a\n{more}\n"
    );
    check(&config, Some(ACL), version, expected);
}

#[test]
fn tls_files() {
    let plain = "medium MOSQ-LISTENER-PLAIN 1";
    let incomplete = "medium MOSQ-TLS-INCOMPLETE 1";
    let pair = "certfile /c\nkeyfile /k";
    check_tls(Version::V2_0, "", &[plain]);
    for half in ["certfile /c", "keyfile /k", "cafile /ca", "capath /ca"] {
        check_tls(Version::V2_0, half, &[incomplete]);
        check_tls(Version::V1_6, half, &[incomplete, plain]);
    }
    check_tls(Version::V2_0, pair, &[]);
    // 1.6 starts this listener without TLS and without an error.
    check_tls(Version::V1_6, pair, &[incomplete, plain]);
    // So an unknown version is judged like 1.6.
    let [password, acl] = ["info MOSQ-OPTION-DEPRECATED 5", "info MOSQ-OPTION-DEPRECATED 6"];
    for files in ["certfile /c", "cafile /ca", pair] {
        check_tls(Version::Unknown, files, &[password, acl, incomplete, plain]);
    }
    let all = format!("{pair}\ncafile /ca");
    check_tls(
        Version::Unknown,
        &all,
        &[password, acl, "low MOSQ-TLS-VERSION 1", "low MOSQ-CA-UNUSED 1"],
    );
    check_tls(Version::V2_0, &all, &["low MOSQ-CA-UNUSED 1"]);
    check_tls(Version::V1_6, &all, &["low MOSQ-TLS-VERSION 1"]);

    check_tls(Version::V2_0, &format!("{pair}\ntls_version tlsv1.2"), &[]);
    check_tls(
        Version::V2_0,
        &format!("{pair}\ntls_version tlsv1.1"),
        &["medium MOSQ-TLS-VERSION 1"],
    );
}

#[test]
fn client_certificates() {
    let pair = "certfile /c\nkeyfile /k";
    let all = "certfile /c\nkeyfile /k\ncafile /ca";
    let require = "require_certificate true";
    let name = "use_identity_as_username true";
    let plain = "medium MOSQ-LISTENER-PLAIN 1";
    let no_tls = "medium MOSQ-CERT-NO-TLS 1";
    let cases: [(String, &[&str]); 9] = [
        (format!("{all}\n{require}"), &["info MOSQ-CERT-NOT-LINKED 1"]),
        (format!("{all}\n{require}\n{name}"), &[]),
        (format!("{all}\n{require}\nuse_subject_as_username 1"), &[]),
        (format!("{all}\n{name}"), &["medium MOSQ-CERT-NOT-REQUESTED 1"]),
        (format!("{pair}\n{require}"), &["medium MOSQ-CERT-NO-CA 1"]),
        (format!("{pair}\n{require}\n{name}"), &["medium MOSQ-CERT-NO-CA 1"]),
        (String::from(require), &[plain, no_tls]),
        (String::from(name), &[plain, no_tls]),
        (String::from("require_certificate false"), &[plain]),
    ];
    for (more, expected) in cases {
        check_tls(Version::V2_0, &more, expected);
    }
}

#[test]
fn preshared_keys() {
    let half = "medium MOSQ-PSK-INCOMPLETE";
    check_tls(Version::V2_0, "psk_hint a\npsk_file /k", &[]);
    check_tls(Version::V2_0, "psk_hint a", &[&format!("{half} 1")]);
    check_tls(
        Version::V2_0,
        "psk_file /k",
        &["medium MOSQ-LISTENER-PLAIN 1", &format!("{half} 7")],
    );
    check_tls(
        Version::V2_0,
        "psk_hint a\npsk_file /k\ncertfile /c\nkeyfile /k",
        &["medium MOSQ-TLS-INCOMPLETE 1"],
    );
}

#[test]
fn protocols() {
    let pair = "certfile /c\nkeyfile /k";
    let [password, acl] = ["info MOSQ-OPTION-DEPRECATED 5", "info MOSQ-OPTION-DEPRECATED 6"];
    let websockets = format!("{pair}\nprotocol websockets");
    check_tls(Version::V2_0, &websockets, &["low MOSQ-WEBSOCKETS-ORIGIN 1"]);
    let origin = format!("{websockets}\nwebsockets_origin https://example.com");
    check_tls(Version::V2_1, &origin, &[password, acl]);
    let http = format!("{pair}\nprotocol http_api");
    check_tls(Version::V2_1, &http, &[password, acl, "medium MOSQ-HTTP-API 1"]);
}

/// The findings about logins for each of [`VERSIONS`].
fn logins(config: &str) -> [Vec<String>; 4] {
    VERSIONS.map(|version| {
        let mut found = found(config, None, version);
        found.retain(|line| ["ANONYMOUS", "NAMES", "LOGIN"].iter().any(|word| line.contains(word)));
        found
    })
}

#[test]
fn who_can_log_in() {
    // Constants, since a repeated array of references needs values that live long enough.
    const UNCLEAR: &str = "high MOSQ-LOGIN-UNCLEAR 1";
    const NOBODY: &str = "medium MOSQ-LOGIN-NOBODY 1";
    const ANONYMOUS: &str = "high MOSQ-ANONYMOUS 1";
    const NAMES: &str = "high MOSQ-NAMES-UNCHECKED 1";
    // For an unknown version, 1.6, 2.0 and 2.1.
    let cases: [(&str, [&[&str]; 4]); 9] = [
        ("", [&[UNCLEAR], &[ANONYMOUS, NAMES], &[NOBODY], &[NOBODY]]),
        ("allow_anonymous true", [&[ANONYMOUS, NAMES]; 4]),
        ("allow_anonymous 0\nallow_anonymous 1", [&[ANONYMOUS, NAMES]; 4]),
        ("allow_anonymous false", [&[UNCLEAR], &[NAMES], &[NOBODY], &[NOBODY]]),
        ("password_file /p", [&[]; 4]),
        ("password_file /p\nallow_anonymous true", [&[ANONYMOUS]; 4]),
        ("psk_file /k", [&[UNCLEAR], &[NAMES], &[NOBODY], &[NOBODY]]),
        // 1.6 does not ask the plugin about clients without a name and password.
        ("auth_plugin /x", [&[UNCLEAR], &[ANONYMOUS], &[], &[]]),
        ("auth_plugin /x\nallow_anonymous true", [&[ANONYMOUS]; 4]),
    ];
    for (more, expected) in cases {
        let logins = logins(&format!("listener 1883\n{more}\n"));
        for (found, expected) in logins.iter().zip(expected) {
            assert_eq!(found, expected, "{more}");
        }
    }
}

#[test]
fn logins_are_less_serious_behind_another_barrier() {
    let open = "allow_anonymous true";
    for listener in [
        "listener 1883 localhost",
        "listener 8883\ncertfile /c\nkeyfile /k\ncafile /ca\nrequire_certificate true",
        "listener 8883\npsk_hint a\npsk_file /k",
    ] {
        for found in logins(&format!("{listener}\n{open}\n")) {
            assert_eq!(found, ["low MOSQ-ANONYMOUS 1", "low MOSQ-NAMES-UNCHECKED 1"]);
        }
    }
    // Without TLS, the required certificate is no barrier.
    for found in logins(&format!("listener 1883\nrequire_certificate true\n{open}\n")) {
        assert_eq!(found, ["high MOSQ-ANONYMOUS 1", "high MOSQ-NAMES-UNCHECKED 1"]);
    }
}

#[test]
fn the_option_of_a_listener_takes_priority() {
    let config = "listener 1883
listener_allow_anonymous true
listener 1884 127.0.0.1
allow_anonymous false
password_file /p
";
    let [_, _, _, found] = logins(config);
    assert_eq!(found, ["high MOSQ-ANONYMOUS 1"]);
}

#[test]
fn with_settings_per_listener_the_last_of_both_options_counts() {
    let start = "per_listener_settings true\nlistener 1883\npassword_file /p\n";
    let [closed, open] = ["listener_allow_anonymous false\n", "allow_anonymous true\n"];
    let [_, _, _, found] = logins(&format!("{start}{closed}{open}"));
    assert_eq!(found, ["high MOSQ-ANONYMOUS 2"]);
    let [_, _, _, found] = logins(&format!("{start}{open}{closed}"));
    assert_eq!(found, Vec::<String>::new());
}

#[test]
fn the_default_listener_with_settings_per_listener() {
    const UNCLEAR: &str = "high MOSQ-LOGIN-UNCLEAR 2";
    const ANONYMOUS: &str = "high MOSQ-ANONYMOUS 2";
    // For an unknown version, 1.6, 2.0 and 2.1. Up to 2.0 the default for
    // `allow_anonymous` does not reach this listener.
    let expected: [&[&str]; 4] = [&[UNCLEAR], &[ANONYMOUS], &[ANONYMOUS], &[]];
    let config = "per_listener_settings true\nport 1883\npassword_file /p\nacl_file /a\n";
    for (found, expected) in logins(config).iter().zip(expected) {
        assert_eq!(found, expected);
    }
    for found in logins(&format!("{config}allow_anonymous false\n")) {
        assert_eq!(found, Vec::<String>::new());
    }

    // Opened by an option, next to a listener that is closed.
    let option = "per_listener_settings true\npassword_file /p\n";
    let [_, old, two, _] = logins(&format!("{option}listener 8883\npassword_file /p\n"));
    assert_eq!(old, [ANONYMOUS]);
    assert_eq!(two, [ANONYMOUS]);
    // Opened by 1.6 because there is no other.
    let [_, old, _, _] = logins(option);
    assert_eq!(old, ["high MOSQ-ANONYMOUS 0"]);
}

#[test]
fn settings_per_listener_switched_off_again() {
    let config = "per_listener_settings true
listener 1883
allow_anonymous false
password_file /p
per_listener_settings false
";
    let [unknown, old, two, new] = logins(config);
    assert_eq!(unknown, ["high MOSQ-LOGIN-UNCLEAR 5"]);
    // The options of the listener have no effect any more.
    assert_eq!(old, ["high MOSQ-ANONYMOUS 2", "high MOSQ-NAMES-UNCHECKED 2"]);
    assert_eq!(two, ["medium MOSQ-LOGIN-NOBODY 2"]);
    assert_eq!(new, Vec::<String>::new());
}

#[test]
fn settings_per_listener() {
    let config = "per_listener_settings true
listener 1883 127.0.0.1
allow_anonymous true
listener 8883
certfile /c
keyfile /k
password_file /p
acl_file /a
";
    check(
        config,
        Some(ACL),
        Version::V2_0,
        &[
            "low MOSQ-ANONYMOUS 2",
            "low MOSQ-NAMES-UNCHECKED 2",
            "low MOSQ-ACL-NONE 2",
            "info MOSQ-LIMIT-CONNECTIONS 4",
            "info MOSQ-LIMIT-MESSAGE 0",
        ],
    );

    // One text cannot stand for two files.
    let several = format!("{config}listener 1885 127.0.0.1\npassword_file /p\nacl_file /b\n");
    let found = found(&several, Some(ACL), Version::V2_0);
    assert!(found.contains(&"medium MOSQ-ACL-NOT-SUPPLIED 8".to_string()));
}

#[test]
fn per_listener_settings_must_come_first() {
    let late = "allow_anonymous false\nper_listener_settings true\n";
    for version in [Version::V1_6, Version::V2_0] {
        assert!(found(late, None, version).contains(&"medium MOSQ-OPTION-MISPLACED 2".to_string()));
    }
    // Before 2.1, repeating it after such an option is refused too.
    let again = "per_listener_settings true\nlistener 1883\nallow_anonymous false
per_listener_settings true\n";
    let misplaced = "medium MOSQ-OPTION-MISPLACED 4".to_string();
    for version in VERSIONS {
        let found = found(again, None, version);
        assert_eq!(found.contains(&misplaced), version != Version::V2_1);
    }
    let early = "per_listener_settings true\npassword_file /p\nlistener 1883 127.0.0.1\n";
    check(
        early,
        None,
        Version::V2_1,
        &[
            "info MOSQ-OPTION-DEPRECATED 1",
            "info MOSQ-OPTION-DEPRECATED 2",
            "medium MOSQ-OPTION-MISPLACED 2",
            "medium MOSQ-LOGIN-NOBODY 3",
            "low MOSQ-ACL-NONE 3",
        ],
    );
}

#[test]
fn plugins_are_out_of_sight() {
    check(
        "plugin /lib/mosquitto_dynamic_security.so
plugin_opt_config_file /etc/dynamic-security.json
listener 1883
allow_anonymous false
",
        None,
        Version::V2_0,
        &[
            "medium MOSQ-LISTENER-PLAIN 3",
            "medium MOSQ-PLUGIN 1",
            "info MOSQ-LIMIT-CONNECTIONS 3",
            "info MOSQ-LIMIT-MESSAGE 0",
        ],
    );
    check(
        "plugin_load a /lib/a.so\nlistener 1883 localhost\nplugin_use a\n",
        None,
        Version::V2_1,
        &["medium MOSQ-PLUGIN 1"],
    );
    check(
        "plugin_load a /lib/a.so\nplugin_use a\nlistener 1883 localhost\n",
        None,
        Version::V2_1,
        &[
            "medium MOSQ-OPTION-MISPLACED 2",
            "medium MOSQ-LOGIN-NOBODY 3",
            "medium MOSQ-PLUGIN 1",
            "low MOSQ-ACL-NONE 3",
        ],
    );
    check(
        &format!("{BASE}auth_plugin /lib/a.so\n"),
        Some(ACL),
        Version::V2_0,
        &["low MOSQ-PLUGIN 9"],
    );
}

#[test]
fn a_missing_or_unused_acl() {
    check(BASE, None, Version::V2_0, &["medium MOSQ-ACL-NOT-SUPPLIED 8"]);
    let without = BASE.replace("acl_file /etc/mosquitto/acl\n", "");
    let none = "medium MOSQ-ACL-NONE 1";
    check(&without, None, Version::V2_0, &[none]);
    check(&without, Some(ACL), Version::V2_0, &[none, "medium MOSQ-ACL-UNUSED a0"]);

    // The file may be named in what was not seen.
    let include = format!("{without}include_dir /etc/mosquitto/conf.d\n");
    check(&include, Some(ACL), Version::V2_0, &["high MOSQ-INCLUDE 8", none]);
}

#[test]
fn control_interface() {
    let [password, acl] = ["info MOSQ-OPTION-DEPRECATED 7", "info MOSQ-OPTION-DEPRECATED 8"];
    let config = format!("{BASE}enable_control_api true\n");
    check(&config, Some(ACL), Version::V2_1, &[password, acl, "info MOSQ-CONTROL-API 9"]);
    let config = config.replace("acl_file /etc/mosquitto/acl\n", "");
    check(
        &config,
        None,
        Version::V2_1,
        &[password, "medium MOSQ-ACL-NONE 1", "medium MOSQ-CONTROL-API 8"],
    );
}

#[test]
fn limits() {
    let no_connections = "info MOSQ-LIMIT-CONNECTIONS 1";
    for value in ["-1", "0"] {
        let config = BASE.replace("max_connections 100", &format!("max_connections {value}"));
        check(&config, Some(ACL), Version::V2_0, &[no_connections]);
    }
    let config = BASE.replace("max_packet_size 100000", "message_size_limit 0");
    check(&config, Some(ACL), Version::V2_0, &["info MOSQ-LIMIT-MESSAGE 0"]);
    let config = BASE.replace("max_packet_size 100000", "message_size_limit 1000");
    check(&config, Some(ACL), Version::V2_0, &[]);
}

#[test]
fn more_listeners_than_the_capacity() {
    let config = format!("{BASE}listener 1\nlistener 2\nallow_anonymous true\n");
    let findings = audit::<2, 32>(config.as_bytes(), Some(ACL.as_bytes()), Version::V2_0);
    let lost: Vec<_> = findings
        .iter()
        .filter(|finding| finding.kind == FindingKind::TooManyListeners)
        .collect();
    assert_eq!(lost.len(), 1);
    assert_eq!(lost[0].severity, Severity::High);
    assert_eq!(lost[0].location.line(), Some(10));

    let findings = audit::<0, 32>(config.as_bytes(), None, Version::V2_0);
    assert_eq!(findings.highest_severity(), Some(Severity::High));
    assert!(!findings.contains(FindingKind::LocalOnly));
}
