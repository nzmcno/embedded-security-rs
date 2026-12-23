//! Server addresses, certificates and tokens.

mod common;

use common::{
    client, client_and, client_with, connect_and, with, CLIENT, GO_CLIENT, NEWEST_CLIENT,
    NEWEST_CONNECT,
};
use embedded_sec_mender_config_audit::{audit_client, Findings, Source, Version};

/// Findings for one address in line 2, for the newest version and for 3.5.3.
fn address(url: &str) -> [String; 2] {
    let line = format!("  \"ServerURL\": \"{url}\",");
    [NEWEST_CLIENT, GO_CLIENT].map(|version| client_with(&[(2, &line)], version))
}

#[test]
fn without_tls() {
    let plain = "high PLAIN-HTTP 2";
    assert_eq!(address("http://updates.fleet.internal"), [plain, plain]);
    assert_eq!(address(r"http:\/\/updates.fleet.internal:80/"), [plain, plain]);
    // Another letter case does not hide it, though the client cannot use it.
    let both = "high PLAIN-HTTP 2, high ADDRESS-UNUSABLE 2";
    assert_eq!(address("HTTP://updates.fleet.internal"), [both, both]);
}

#[test]
fn on_the_device() {
    let on_device = "info ADDRESS-ON-DEVICE 2";
    for url in ["http://localhost:8080", "http://127.0.0.1", "https://localhost"] {
        assert_eq!(address(url), [on_device, on_device], "{url}");
    }
    assert_eq!(address("http://[::1]:80")[1], on_device);
}

#[test]
fn unusable() {
    let unusable = "high ADDRESS-UNUSABLE 2";
    for url in ["updates.fleet.internal", "https://[2001:db8::1]"] {
        assert_eq!(address(url), [unusable, ""], "{url}");
    }
    for url in [" https://updates.fleet.internal", "ftp://updates.fleet.internal"] {
        assert_eq!(address(url), [unusable, unusable], "{url}");
    }
    assert_eq!(
        address("https://device:secret@updates.fleet.internal"),
        [
            "medium PASSWORD-IN-URL 2, high ADDRESS-UNUSABLE 2",
            "medium PASSWORD-IN-URL 2"
        ]
    );
}

#[test]
fn examples() {
    let example = "medium EXAMPLE-VALUE 2";
    for url in ["https://docker.mender.io", "https://mender.example.com"] {
        assert_eq!(address(url), [example, example], "{url}");
    }
    assert_eq!(address("https://hosted.mender.io"), ["", ""]);
}

#[test]
fn several_servers_are_one_finding() {
    let servers = r#"  "Servers": [{"ServerURL": "https://a.fleet.internal"},
        {"ServerURL": "http://b.fleet.internal"},
        {"ServerURL": "http://c.fleet.internal"}],"#;
    let text = with(CLIENT, &[(2, servers)]);
    let source = Source::Text(text.as_bytes());
    let findings: Findings<8> = audit_client(source, Source::Absent, NEWEST_CLIENT);
    assert_eq!(common::found(&findings), "high PLAIN-HTTP 3");
    assert_eq!(findings.iter().next().unwrap().count, 2);
}

#[test]
fn missing() {
    for (line, newest, go) in [
        ("\"Servers\": [],", "medium SERVER-MISSING 2", "medium SERVER-MISSING 2"),
        ("\"Servers\": [{}],", "medium SERVER-MISSING 2", "medium SERVER-MISSING 2"),
        ("\"Servers\": null,", "medium SERVER-MISSING 2", "medium SERVER-MISSING"),
        ("\"ServerURL\": \"\",", "medium SERVER-MISSING 2", "medium SERVER-MISSING 2"),
        ("", "medium SERVER-MISSING", "medium SERVER-MISSING"),
        (
            "\"Servers\": [5],",
            "medium VALUE-TYPE 2, medium SERVER-MISSING 2",
            "high VALUE-TYPE 2",
        ),
    ] {
        assert_eq!(client_with(&[(2, line)], NEWEST_CLIENT), newest, "{line}");
        assert_eq!(client_with(&[(2, line)], GO_CLIENT), go, "{line}");
    }
}

#[test]
fn both_kinds_of_lists() {
    let servers = r#""Servers": [{"ServerURL": "http://b.fleet.internal"}]"#;
    for version in [NEWEST_CLIENT, GO_CLIENT] {
        assert_eq!(
            client_and(servers, version),
            "high SERVERS-CONFLICT 2, high PLAIN-HTTP 4"
        );
    }
}

#[test]
fn certificates() {
    for (settings, expected) in [
        (r#""SkipVerify": true"#, "high CERT-NOT-CHECKED 4"),
        (r#""SkipVerify": false"#, ""),
        (
            r#""ServerCertificate": "/etc/mender/server.crt""#,
            "info SERVER-CERT-ADDED 4",
        ),
        (
            r#""ServerCertificate": "/tmp/server.crt""#,
            "high PATH-TEMPORARY 4, info SERVER-CERT-ADDED 4",
        ),
        (
            r#""ServerCertificate": "/usr/share/doc/mender/demo.crt""#,
            "low PATH-SHARED 4, medium EXAMPLE-VALUE 4, info SERVER-CERT-ADDED 4",
        ),
        (
            r#""ServerCertificate": "/etc/mender/server.crt", "SkipVerify": true"#,
            "high CERT-NOT-CHECKED 4",
        ),
    ] {
        assert_eq!(client_and(settings, NEWEST_CLIENT), expected, "{settings}");
    }
}

#[test]
fn tokens() {
    for (token, expected) in [
        ("eyJh.eyJz.c2ln", "info TENANT-TOKEN 4"),
        ("Paste your token here", "low TOKEN-UNCLEAR 4, info TENANT-TOKEN 4"),
        ("", ""),
    ] {
        let setting = format!("\"TenantToken\": \"{token}\"");
        assert_eq!(client_and(&setting, NEWEST_CLIENT), expected, "{token}");
    }
    let servers = r#""Servers": [{"ServerURL": "https://a.fleet.internal",
        "TenantToken": "eyJh.eyJz.c2ln"}],"#;
    let text = with(CLIENT, &[(2, servers)]);
    assert_eq!(client(&text, NEWEST_CLIENT), "info TENANT-TOKEN 3");
    // It is a secret also if the version ignores it.
    assert_eq!(
        client(&text, Some(Version::new(5, 1, 1))),
        "low SETTING-IGNORED 3, info TENANT-TOKEN 3"
    );
}

/// `mender-connect` 1.x connects by itself, later versions ignore these settings.
#[test]
fn servers_of_mender_connect() {
    let settings = r#""ServerURL": "http://updates.fleet.internal", "SkipVerify": true"#;
    assert_eq!(
        connect_and(settings, Some(Version::new(1, 2, 1))),
        "high PLAIN-HTTP 6, high CERT-NOT-CHECKED 6, \
         medium SESSION-NO-LIMIT, medium CHROOT-CHECK-OLD 5"
    );
    assert_eq!(
        connect_and(settings, NEWEST_CONNECT),
        "low SETTING-IGNORED 6, low SETTING-IGNORED 6"
    );
}
