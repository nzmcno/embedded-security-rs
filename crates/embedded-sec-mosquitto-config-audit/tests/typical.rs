//! The configurations of the README: an open broker, and the steps to a closed
//! one.

mod common;

use common::check;
use embedded_sec_mosquitto_config_audit::Version;

const PLAIN: &str = "medium MOSQ-LISTENER-PLAIN 1";
const ANONYMOUS: &str = "high MOSQ-ANONYMOUS 1";
const NO_ACL: &str = "medium MOSQ-ACL-NONE 1";
const UNLIMITED: &str = "info MOSQ-LIMIT-CONNECTIONS 1";

const ACL: &str = include_str!("../examples/acl.txt");
const LAST_STEP: &str = include_str!("../examples/mosquitto.conf");

#[test]
fn an_open_broker() {
    let config = "listener 1883\nallow_anonymous true\n";
    let names = "high MOSQ-NAMES-UNCHECKED 1";
    let expected = [PLAIN, ANONYMOUS, names, NO_ACL, UNLIMITED];
    check(config, None, Version::V2_1, &expected);
}

#[test]
fn step_by_step() {
    let passwords = "listener 1883\nallow_anonymous true\npassword_file /etc/mosquitto/passwd\n";
    let deprecated = "info MOSQ-OPTION-DEPRECATED 3";
    check(
        passwords,
        None,
        Version::V2_1,
        &[deprecated, PLAIN, ANONYMOUS, NO_ACL, UNLIMITED],
    );

    // The new listener has TLS, so only the old one is mentioned.
    let both = format!(
        "{passwords}listener 8883\ncertfile /etc/mosquitto/server.crt
keyfile /etc/mosquitto/server.key\n"
    );
    let anonymous = "high MOSQ-ANONYMOUS 4";
    check(
        &both,
        None,
        Version::V2_1,
        &[deprecated, PLAIN, ANONYMOUS, anonymous, NO_ACL, UNLIMITED],
    );

    let closed = both.replace("allow_anonymous true", "allow_anonymous false");
    check(&closed, None, Version::V2_1, &[deprecated, PLAIN, NO_ACL, UNLIMITED]);
}

#[test]
fn the_last_step() {
    check(LAST_STEP, Some(ACL), Version::V2_0, &[]);
    let deprecated = ["info MOSQ-OPTION-DEPRECATED 10", "info MOSQ-OPTION-DEPRECATED 12"];
    check(LAST_STEP, Some(ACL), Version::V2_1, &deprecated);
}
