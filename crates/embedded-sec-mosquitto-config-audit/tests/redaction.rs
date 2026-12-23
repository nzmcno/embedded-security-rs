//! No output contains a part of a password, key, name, address, topic or path.

mod common;

use common::VERSIONS;
use embedded_sec_mosquitto_config_audit::{audit, Findings};
use std::collections::BTreeSet;

const CONFIG: &str = "listener 8883 gateway-host.example
certfile /srv/tls-material/server
keyfile /srv/tls-material/server
psk_hint hint-for-sensors
allow_anonymous true
password_file /srv/pw-store/users
auth_plugin /srv/plugin-files/login
auth_opt_password_name plugin-secret-value
acl_file /srv/access-files/rules
connection bridge-to-headquarters
address headquarters-host.example:8883
remote_username remote-user-name
remote_password remote-secret-value
local_password local-secret-value
bridge_psk 0123456789abcdef
bridge_identity name-at-headquarters
topic private-topic/# both 0 \"\" remote-prefix/
topic # in
";

const ACL: &str = "topic public-topic/#
user user-of-the-gateway
topic write secret-topic/#
pattern deny private-pattern/#
pattern client-pattern/%c
";

/// Every run of 8 characters of the values that must not appear.
fn forbidden() -> Vec<String> {
    let mut runs = Vec::new();
    for value in [
        "gateway-host.example",
        "/srv/tls-material/server",
        "hint-for-sensors",
        "/srv/pw-store/users",
        "/srv/plugin-files/login",
        "plugin-secret-value",
        "/srv/access-files/rules",
        "bridge-to-headquarters",
        "headquarters-host.example",
        "remote-user-name",
        "remote-secret-value",
        "local-secret-value",
        "0123456789abcdef",
        "name-at-headquarters",
        "private-topic",
        "remote-prefix",
        "public-topic",
        "user-of-the-gateway",
        "secret-topic",
        "private-pattern",
        "client-pattern",
    ] {
        // All values are ASCII.
        runs.extend((8..=value.len()).map(|end| value[end - 8..end].to_string()));
    }
    runs
}

fn output(findings: &Findings<64>) -> String {
    let mut output = format!("{findings:?}\n");
    for finding in findings.iter() {
        output += &format!("{finding}\n{finding:?}\n{}\n", finding.kind.code());
    }
    output
}

/// Audits all pairs of texts and searches the output. Most print the same, so each
/// distinct output is searched once.
fn assert_nothing_leaks(texts: impl Iterator<Item = (Vec<u8>, Vec<u8>)>) {
    let mut outputs = BTreeSet::new();
    for (config, acl) in texts {
        for version in VERSIONS {
            outputs.insert(output(&audit::<2, 64>(&config, Some(acl.as_slice()), version)));
        }
    }
    assert!(!outputs.is_empty());
    let forbidden = forbidden();
    for output in &outputs {
        for run in &forbidden {
            assert!(!output.contains(run.as_str()), "{run:?} in {output:?}");
        }
    }
}

/// Every text that `change` makes of one of the two texts, next to the other one.
fn changed(change: impl Fn(&[u8], usize) -> Vec<u8>) -> Vec<(Vec<u8>, Vec<u8>)> {
    let (config, acl) = (CONFIG.as_bytes(), ACL.as_bytes());
    let configs = (0..config.len()).map(|index| (change(config, index), acl.to_vec()));
    let acls = (0..acl.len()).map(|index| (config.to_vec(), change(acl, index)));
    configs.chain(acls).collect()
}

#[test]
fn intact_and_truncated() {
    let intact = (CONFIG.as_bytes().to_vec(), ACL.as_bytes().to_vec());
    assert_nothing_leaks([intact].into_iter());
    assert_nothing_leaks(changed(|text, end| text[..end].to_vec()).into_iter());
    // Lines that begin in the middle of a value.
    assert_nothing_leaks(changed(|text, start| text[start..].to_vec()).into_iter());
}

#[test]
fn damaged() {
    for byte in [b'\n', b' ', b'\t', b'#', b'/', b'"', 0, 0xFF] {
        let texts = changed(|text, index| {
            let mut damaged = text.to_vec();
            damaged[index] = byte;
            damaged
        });
        assert_nothing_leaks(texts.into_iter());
    }
}

#[test]
fn the_texts_are_swapped() {
    let swapped = (ACL.as_bytes().to_vec(), CONFIG.as_bytes().to_vec());
    assert_nothing_leaks([swapped].into_iter());
}
