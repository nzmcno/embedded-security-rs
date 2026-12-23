//! Lines, words and values of the configuration.

mod common;

use common::{check, ACL, BASE};
use embedded_sec_mosquitto_config_audit::{audit, FindingKind, Version};

/// Audits [`BASE`] with one more line, which is line 9.
fn check_line(line: &str, version: Version, expected: &[&str]) {
    check(&format!("{BASE}{line}\n"), Some(ACL), version, expected);
}

#[test]
fn lines_without_findings() {
    for line in [
        "",
        "    ",
        "\r",
        "# comment",
        "#\tlistener 1883",
        "persistence true",
        "persistence 1\r",
        "   persistence    false",
        "persistence true # the rest is ignored",
        "retained_persistence true",
        "sys_interval 10 seconds",
        "memory_limit 9000000000",
        "pid_file /run/caf\u{E9} 1.pid",
        "log_dest file /var/log/mosquitto.log",
        "log_type error",
        "retry_interval",
        "retain_expiry_interval 5",
    ] {
        check_line(line, Version::V2_0, &[]);
    }
}

#[test]
fn lines_that_are_refused() {
    for (line, expected) in [
        ("  # comment", "medium MOSQ-COMMENT-INDENTED 9"),
        ("persistence\ttrue", "medium MOSQ-TAB 9"),
        ("\tpersistence true", "medium MOSQ-TAB 9"),
        ("\t", "medium MOSQ-TAB 9"),
        ("Persistence true", "medium MOSQ-OPTION-UNKNOWN 9"),
        ("password secret", "medium MOSQ-OPTION-MISPLACED 9"),
        ("plugin_opt_file /x", "medium MOSQ-OPTION-MISPLACED 9"),
        ("auth_plugin_deny_special_chars true", "medium MOSQ-OPTION-MISPLACED 9"),
        ("persistence", "medium MOSQ-VALUE-MISSING 9"),
        ("persistence   ", "medium MOSQ-VALUE-MISSING 9"),
        ("pid_file", "medium MOSQ-VALUE-MISSING 9"),
        ("pid_file  \t ", "medium MOSQ-VALUE-MISSING 9"),
        ("persistence TRUE", "medium MOSQ-VALUE-MALFORMED 9"),
        ("persistence yes", "medium MOSQ-VALUE-MALFORMED 9"),
        ("persistence true#", "medium MOSQ-VALUE-MALFORMED 9"),
        ("sys_interval 0x10", "medium MOSQ-VALUE-MALFORMED 9"),
        ("sys_interval 2147483648", "medium MOSQ-VALUE-MALFORMED 9"),
        ("pid_file /run/a\tb", "medium MOSQ-VALUE-MALFORMED 9"),
        ("max_qos 3", "medium MOSQ-VALUE-MALFORMED 9"),
        ("tls_version tlsv1", "medium MOSQ-VALUE-MALFORMED 9"),
        ("tls_version TLSv1.2", "medium MOSQ-VALUE-MALFORMED 9"),
        ("protocol mqtts", "medium MOSQ-VALUE-MALFORMED 9"),
        ("protocol http_api", "medium MOSQ-VALUE-MALFORMED 9"),
        ("message_size_limit 268435456", "medium MOSQ-VALUE-MALFORMED 9"),
        ("message_size_limit -1", "medium MOSQ-VALUE-MALFORMED 9"),
        ("websockets_origin example.com", "medium MOSQ-OPTION-VERSION 9"),
        ("trace_level 1", "medium MOSQ-OPTION-VERSION 9"),
    ] {
        check_line(line, Version::V2_0, &[expected]);
    }
}

#[test]
fn versions_know_different_options() {
    let deprecated = ["info MOSQ-OPTION-DEPRECATED 7", "info MOSQ-OPTION-DEPRECATED 8"];
    let [password, acl] = deprecated;
    check_line("global_max_connections 9", Version::V2_1, &deprecated);
    check_line(
        "global_max_connections 9",
        Version::Unknown,
        &[
            password,
            acl,
            "info MOSQ-OPTION-VERSION 9",
            "medium MOSQ-TLS-INCOMPLETE 1",
            "medium MOSQ-LISTENER-PLAIN 1",
        ],
    );
    let old = "listener 1883 localhost\nallow_anonymous false\npassword_file /p\nacl_file /a\n";
    let no_limit = "info MOSQ-LIMIT-MESSAGE 0";
    let refused = "medium MOSQ-OPTION-VERSION 5";
    let cases: [(&str, &[&str]); 3] = [
        ("trace_level 1", &[no_limit]),
        ("plugin /x", &[refused, no_limit]),
        ("plugin_opt_x 1", &[refused, no_limit]),
    ];
    for (line, expected) in cases {
        check(&format!("{old}{line}\n"), Some(ACL), Version::V1_6, expected);
    }
}

#[test]
fn repeated_options() {
    let refused = "medium MOSQ-OPTION-REPEATED 9";
    let last = "low MOSQ-OPTION-REPEATED 9";
    check_line("allow_anonymous false", Version::V2_0, &[last]);
    check_line("max_packet_size 200", Version::V2_0, &[last]);
    // The last value counts.
    check_line(
        "allow_anonymous true",
        Version::V2_0,
        &[last, "high MOSQ-ANONYMOUS 1"],
    );
    check_line("password_file /b", Version::V2_0, &[refused]);
    let [password, acl] = ["info MOSQ-OPTION-DEPRECATED 7", "info MOSQ-OPTION-DEPRECATED 8"];
    check_line(
        "password_file /b",
        Version::V2_1,
        &[password, acl, "info MOSQ-OPTION-DEPRECATED 9", last],
    );
    // A new listener starts anew.
    let more = "listener 8884\ncertfile /c\nkeyfile /k\nmax_connections 5";
    check_line(more, Version::V2_0, &[]);
}

#[test]
fn damaged_texts() {
    let config = format!("\u{FEFF}{BASE}");
    check(&config, Some(ACL), Version::V2_0, &["medium MOSQ-BYTE-ORDER-MARK 1"]);

    // What follows the NUL byte is not read.
    let config = format!("{BASE}# \0\nallow_anonymous true\nunknown\n");
    check(&config, Some(ACL), Version::V2_0, &["high MOSQ-NUL-BYTE 9"]);
}

#[test]
fn bytes_that_are_no_text() {
    let mut config = BASE.as_bytes().to_vec();
    config.extend_from_slice(b"pid_file /run/\xFF\n\xFF\xFE\n");
    let findings = audit::<1, 8>(&config, Some(ACL.as_bytes()), Version::V2_0);
    let kinds: Vec<_> = findings.iter().map(|finding| finding.kind).collect();
    assert_eq!(kinds, [FindingKind::ValueMalformed, FindingKind::OptionUnknown]);
}

#[test]
fn complete_messages() {
    let config = "listener 1883\nallow_anonymous true\npersistence yes\nport 1884\n";
    let findings = audit::<1, 32>(config.as_bytes(), None, Version::V2_1);
    let messages: Vec<_> = findings.iter().map(ToString::to_string).collect();
    assert_eq!(
        messages[..5],
        [
            "[medium] MOSQ-VALUE-MALFORMED: line 3: persistence: value is refused or read differently",
            "[info] MOSQ-OPTION-DEPRECATED: line 4: port: deprecated in version 2.1",
            "[medium] MOSQ-LISTENER-PLAIN: line 4: listener has no TLS",
            "[high] MOSQ-ANONYMOUS: line 4: clients without a user name are accepted (see line 2)",
            "[high] MOSQ-NAMES-UNCHECKED: line 4: any user name is accepted without a check \
             (see line 2)",
        ]
    );
    assert_eq!(
        messages[messages.len() - 2],
        "[medium] MOSQ-ACL-NONE: line 4: no ACL, clients may read and write all topics (2 places)"
    );
}
