//! What the configuration means for the device itself, and the typical configurations of
//! the README.

mod common;

use common::{audit_text, check, client, found, newest, replace, CLIENT};
use embedded_sec_openvpn_config_audit::Version;

#[test]
fn management() {
    check(
        client,
        &[
            ("management 127.0.0.1 7505", "medium MANAGEMENT-LOCAL 14"),
            ("management localhost 7505 pass.txt", ""),
            ("management 0.0.0.0 7505", "high MANAGEMENT-OPEN 14"),
            ("management tunnel 7505", "high MANAGEMENT-OPEN 14"),
            ("management 192.0.2.1 7505 pass.txt", "medium MANAGEMENT-NETWORK 14"),
            ("management /run/vpn.sock unix", "medium MANAGEMENT-LOCAL 14"),
            (
                "management /run/vpn.sock unix\nmanagement-client-user example",
                "",
            ),
        ],
    );
}

#[test]
fn programs() {
    check(
        client,
        &[
            ("up /etc/up.sh", "low SCRIPT-BLOCKED 14"),
            ("script-security 1\nup /etc/up.sh", "low SCRIPT-BLOCKED 15>14"),
            ("script-security 2\nup /etc/up.sh", "low SCRIPT 15"),
            ("script-security 2", "info SCRIPTS-ALLOWED 14"),
            ("script-security 3", "medium PASSWORD-ENV 14"),
            ("script-security 9", "medium OPTION-REFUSED 14"),
            ("dns-updown disable", ""),
            ("plugin /usr/lib/x.so", "low CODE 14"),
            ("engine pkcs11", "low CODE 14"),
            ("up /tmp/up.sh", "medium TMP-PATH 14, low SCRIPT-BLOCKED 14"),
            ("log /tmp/vpn.log", "low TMP-PATH 14"),
            ("verb 6", ""),
            ("verb 7", "medium KEYS-IN-LOG 14"),
        ],
    );
    let old = found(&audit_text(
        &format!("{CLIENT}persist-key\nscript-security 9\n"),
        Some(Version::V2_6),
    ));
    assert_eq!(old, "medium PASSWORD-ENV 15");
}

#[test]
fn privileges() {
    let user = |by| newest(&replace(CLIENT, "user example-vpn", by));
    assert_eq!(user("user root\n"), "medium KEEPS-PRIVILEGES 11");
    assert_eq!(user("user nobody\n"), "info SHARED-ACCOUNT 11");
    // The group is now in line 11.
    assert_eq!(user(""), "low KEEPS-PRIVILEGES 11");
    assert_eq!(user("chroot /var/empty\n"), "medium CHROOT-ALONE 11");
    let text = replace(CLIENT, "persist-tun", "");
    assert_eq!(newest(&text), "low NOT-PERSISTENT 11");
}

#[test]
fn typical_configurations() {
    let sample = "client
dev tun
proto udp
remote vpn.example.net 1194
resolv-retry infinite
nobind
persist-tun
ca ca.crt
cert client.crt
key client.key
remote-cert-tls server
verb 3
";
    assert_eq!(newest(sample), "low NO-CONTROL-KEY 0, low KEEPS-PRIVILEGES 0");

    let old = "client
dev tun
remote vpn.example.net 1194
ca ca.crt
cert client.crt
key client.key
comp-lzo
auth-user-pass login.txt
script-security 2
up /etc/openvpn/update-resolv-conf
";
    assert_eq!(
        found(&audit_text(old, None)),
        "medium COMPRESSION 7, low PASSWORD-FILE 8, low SCRIPT 10, \
         medium OLD-DEFAULT-CIPHER 0, low TLS-DEFAULT 0, low NO-CONTROL-KEY 0, \
         high SERVER-NOT-VERIFIED 0, info PASSWORD-CACHED 8, low KEEPS-PRIVILEGES 0"
    );
}
