//! `strongswan.conf`. Expected findings were derived by hand from the README.

mod common;

use common::{check_alone, list, newest, CHARON};
use embedded_sec_ipsec_config_audit::{audit, Format, Policy, Source};

/// Audits settings inside of `charon`, from line 3.
#[track_caller]
fn check(cases: &[(&str, &[&str])]) {
    for (settings, expected) in cases {
        let config = format!("{CHARON}{settings}\n}}\n");
        let found = list(&[(Format::Strongswan, config.as_str())], Policy::new());
        assert_eq!(found, *expected, "{settings}");
    }
}

#[test]
fn switches() {
    check(&[
        ("", &[]),
        ("send_vendor_id = no", &[]),
        ("signature_authentication = yes", &[]),
        (
            "i_dont_care_about_security_and_use_aggressive_mode_psk = yes",
            &["medium IPS-AGGRESSIVE-PSK-ALLOWED 3"],
        ),
        (
            "accept_unencrypted_mainmode_messages = yes",
            &["medium IPS-RISKY-SWITCH 3"],
        ),
        ("accept_private_algs = yes", &["low IPS-RISKY-SWITCH 3"]),
        ("send_vendor_id = yes", &["info IPS-RISKY-SWITCH 3"]),
        ("signature_authentication = no", &["low IPS-RISKY-SWITCH 3"]),
        (
            "accept_crls = maybe",
            &["medium IPS-VALUE-MALFORMED 3", "low IPS-RISKY-SWITCH 3"],
        ),
        ("x509 {\nenforce_critical = no\n}", &["medium IPS-RISKY-SWITCH 4"]),
        ("rdn_matching = relaxed", &["low IPS-RISKY-SWITCH 3"]),
        ("rdn_matching = strict", &[]),
        ("replay_window = 0", &["medium IPS-NO-REPLAY-PROTECTION 3"]),
        (
            "plugins {\nload-tester {\nenable = yes\n}\n}",
            &["high IPS-LOAD-TESTER 5"],
        ),
        (
            "plugins {\nsave-keys {\nesp = yes\nike = yes\n}\n}",
            &["medium IPS-KEYS-SAVED 5", "medium IPS-KEYS-SAVED 6"],
        ),
        ("send_vendor_id =", &[]),
    ]);
}

#[test]
fn limits() {
    check(&[
        ("cookie_threshold = 30", &[]),
        ("cookie_threshold = 0", &["low IPS-FLOOD-LIMIT 3"]),
        ("block_threshold = 51", &["low IPS-FLOOD-LIMIT 3"]),
        ("half_open_timeout = 300", &[]),
        ("block_threshold = -1", &["medium IPS-VALUE-MALFORMED 3"]),
    ]);
}

#[test]
fn revocation() {
    check(&[
        ("load = random nonce x509 revocation constraints", &[]),
        ("load = random nonce x509 revocation! constraints", &[]),
        ("load = random nonce x509", &["medium IPS-REVOCATION-OFF 3"]),
        (
            "plugins {\nrevocation {\nload = no\n}\n}",
            &["medium IPS-REVOCATION-OFF 5"],
        ),
        (
            "plugins {\nrevocation {\nenable_crl = no\n}\n}",
            &["low IPS-REVOCATION-OFF 5"],
        ),
        (
            "plugins {\nrevocation {\nenable_crl = no\nenable_ocsp = no\n}\n}",
            &["medium IPS-REVOCATION-OFF 5", "medium IPS-REVOCATION-OFF 6"],
        ),
    ]);
}

#[test]
fn logs() {
    check(&[
        ("syslog {\ndaemon {\nike = 2\n}\n}", &[]),
        (
            "syslog {\ndaemon {\ndefault = 4\nenc = 3\n}\n}",
            &["medium IPS-LOG-SECRETS 5", "low IPS-LOG-RAW 6"],
        ),
        (
            "filelog {\nmain {\npath = /tmp/charon.log\n}\n}",
            &["low IPS-FILE-REPLACEABLE 5"],
        ),
        (
            "filelog {\n/tmp/charon {\n}\n}",
            &["low IPS-FILE-REPLACEABLE 4"],
        ),
        ("journal {\nike = 4\n}", &["medium IPS-LOG-SECRETS 4"]),
    ]);
}

#[test]
fn sockets() {
    let socket = |address: &str| format!("plugins {{\nvici {{\nsocket = {address}\n}}\n}}");
    for (address, expected) in [
        ("unix:///run/charon.vici", None),
        ("unix:///tmp/charon.vici", Some("medium IPS-FILE-REPLACEABLE 5")),
        ("tcp://127.0.0.1:4502", Some("medium IPS-CONTROL-SOCKET 5")),
        ("tcp://[::1]:4502", Some("medium IPS-CONTROL-SOCKET 5")),
        ("tcp://0.0.0.0:4502", Some("high IPS-CONTROL-SOCKET 5")),
        ("tcp://device.example:4502", Some("high IPS-CONTROL-SOCKET 5")),
        ("/run/charon.vici", Some("medium IPS-VALUE-MALFORMED 5")),
    ] {
        let settings = socket(address);
        let config = format!("{CHARON}{settings}\n}}\n");
        let found = list(&[(Format::Strongswan, config.as_str())], newest());
        assert_eq!(found, Vec::from_iter(expected), "{address}");
    }
}

#[test]
fn users() {
    check_alone(
        Format::Strongswan,
        newest(),
        &[
            ("charon {\n}\n", &["info IPS-RUNS-AS-ROOT -"]),
            ("charon {\n user = root\n}\n", &["low IPS-RUNS-AS-ROOT 2"]),
            ("charon-systemd {\n user = vpn\n}\n", &[]),
        ],
    );
}

#[test]
fn secrets_and_the_rest() {
    check(&[
        (
            "plugins {\neap-radius {\nsecret = a\nservers {\nb {\nsecret = c\n}\n}\n}\n}",
            &["info IPS-SECRET-IN-TEXT 5"],
        ),
        (
            "plugins {\nsql {\ndatabase = mysql://a:b@db.example/c\n}\n}",
            &["info IPS-SECRET-IN-TEXT 5"],
        ),
        // Settings that are not judged are counted.
        ("threads = 16\nretransmit_tries = 5", &["info IPS-NOT-JUDGED 3"]),
    ]);
}

#[test]
fn a_file_from_strongswan_d() {
    // The usual files of a plugin, which `strongswan.conf` includes inside of
    // `charon.plugins`.
    let main = Source::new(Format::Strongswan, b"charon {\n user = vpn\n}\n");
    let plugin = Source::new(Format::Strongswan, b"load-tester {\n enable = yes\n}\n");
    let codes = |sources: &[Source<'_>]| -> Vec<&str> {
        let findings = audit::<8>(sources, &Policy::new());
        findings.iter().map(|finding| finding.kind.code()).collect()
    };
    assert_eq!(
        codes(&[main, plugin.within("charon.plugins")]),
        ["IPS-LOAD-TESTER"]
    );
    // Without that, the section stands where nobody reads it.
    assert_eq!(codes(&[main, plugin]), ["IPS-SECTION-UNUSED", "IPS-NOT-JUDGED"]);
}
