//! Bridges to other brokers.

mod common;

use common::{check, ACL, BASE};
use embedded_sec_mosquitto_config_audit::Version;

/// Audits [`BASE`] with a bridge that starts on line 9.
fn check_bridge(options: &[&str], expected: &[&str]) {
    let config = format!("{BASE}connection a\n{}\n", options.join("\n"));
    check(&config, Some(ACL), Version::V2_0, expected);
}

const ADDRESS: &str = "address 192.0.2.1:8883";
const TOPIC: &str = "topic site/# out 1";
const CA: &str = "bridge_cafile /ca";
const PLAIN: &str = "medium MOSQ-BRIDGE-PLAIN 9";
const INCOMPLETE: &str = "medium MOSQ-BRIDGE-INCOMPLETE 9";

#[test]
fn encryption() {
    let insecure = "bridge_insecure true";
    check_bridge(&[ADDRESS, TOPIC, CA], &[]);
    check_bridge(&[ADDRESS, TOPIC, "bridge_capath /ca"], &[]);
    check_bridge(&[ADDRESS, TOPIC, CA, insecure], &["medium MOSQ-BRIDGE-INSECURE 9"]);
    check_bridge(&[ADDRESS, TOPIC, CA, "bridge_insecure false"], &[]);
    check_bridge(&[ADDRESS, TOPIC], &[PLAIN]);
    check_bridge(&[ADDRESS, TOPIC, insecure], &[PLAIN]);
    // A client certificate alone does not switch on TLS.
    check_bridge(&[ADDRESS, TOPIC, "bridge_certfile /c", "bridge_keyfile /k"], &[PLAIN]);
    check_bridge(&["address 127.0.0.1 localhost:1884", TOPIC], &[]);
    check_bridge(&["address 127.0.0.1 192.0.2.1", TOPIC], &[PLAIN]);
}

#[test]
fn certificates_of_the_system() {
    let config = format!("{BASE}connection a\n{ADDRESS}\n{TOPIC}\nbridge_tls_use_os_certs true\n");
    check(
        &config,
        Some(ACL),
        Version::V2_1,
        &["info MOSQ-OPTION-DEPRECATED 7", "info MOSQ-OPTION-DEPRECATED 8"],
    );
}

#[test]
fn secrets_and_preshared_keys() {
    let secret = "low MOSQ-BRIDGE-SECRET 12";
    let [psk, identity] = ["bridge_psk 0123", "bridge_identity a"];
    check_bridge(&[ADDRESS, TOPIC, psk, identity], &[secret]);
    check_bridge(&[ADDRESS, TOPIC, psk], &[secret, INCOMPLETE]);
    check_bridge(&[ADDRESS, TOPIC, identity], &[INCOMPLETE]);
    check_bridge(&[ADDRESS, TOPIC, psk, identity, CA], &[secret, INCOMPLETE]);
    for name in ["remote_password", "password", "local_password"] {
        check_bridge(&[ADDRESS, TOPIC, &format!("{name} secret"), CA], &[secret]);
    }
}

#[test]
fn topics() {
    for (topic, expected) in [
        ("topic a/# both", None),
        ("topic #", Some("low MOSQ-BRIDGE-TOPIC 12")),
        ("topic # out 0", Some("low MOSQ-BRIDGE-TOPIC 12")),
        ("topic # in", Some("medium MOSQ-BRIDGE-TOPIC 12")),
        ("topic +/# Both 2", Some("medium MOSQ-BRIDGE-TOPIC 12")),
        ("topic # in 0 site/", None),
        ("topic $CONTROL/# in", Some("medium MOSQ-BRIDGE-CONTROL 12")),
        ("topic $CONTROL/# out", None),
        ("topic", Some("medium MOSQ-VALUE-MISSING 12")),
        ("topic # inn", Some("medium MOSQ-VALUE-MALFORMED 12")),
        ("topic a out 3", Some("medium MOSQ-VALUE-MALFORMED 12")),
        ("topic a # comment", Some("medium MOSQ-VALUE-MALFORMED 12")),
    ] {
        let expected: Vec<&str> = expected.into_iter().collect();
        check_bridge(&[ADDRESS, CA, topic, TOPIC], &expected);
    }
}

#[test]
fn incomplete_bridges() {
    check_bridge(&[ADDRESS, CA], &[INCOMPLETE]);
    check_bridge(&[TOPIC, CA], &[INCOMPLETE]);
    check_bridge(&["address # none", TOPIC, CA], &["medium MOSQ-VALUE-MALFORMED 10", INCOMPLETE]);
    check_bridge(
        &[ADDRESS, TOPIC, CA, "addresses 192.0.2.2"],
        &["medium MOSQ-OPTION-REPEATED 13"],
    );
}

#[test]
fn bridges_are_judged_one_by_one() {
    let more = "connection b\naddress 192.0.2.2\ntopic a\nbridge_cafile /ca";
    check_bridge(&[ADDRESS, TOPIC, more], &[PLAIN]);
    let more = "connection b\naddress 192.0.2.2\ntopic a";
    check_bridge(&[ADDRESS, TOPIC, CA, more], &["medium MOSQ-BRIDGE-PLAIN 13"]);
    // Before the first `connection` there is nothing to set up.
    let config = format!("{BASE}{ADDRESS}\n");
    let expected = ["medium MOSQ-OPTION-MISPLACED 9"];
    check(&config, Some(ACL), Version::V2_0, &expected);
}
