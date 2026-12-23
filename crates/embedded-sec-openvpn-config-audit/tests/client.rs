//! What a client checks and stores.

mod common;

use common::{check, client, newest, replace, CLIENT};

/// Findings if these lines take the place of `remote-cert-tls server` in line 9.
fn checked_by(lines: &str) -> String {
    newest(&replace(CLIENT, "remote-cert-tls server", &format!("{lines}\n")))
}

#[test]
fn identity_of_the_server() {
    check(
        checked_by,
        &[
            ("", "high SERVER-NOT-VERIFIED 0"),
            ("verify-x509-name vpn.example.net name", ""),
            ("verify-x509-name \"CN=vpn.example.net\"", ""),
            ("verify-x509-name vpn name-prefix", "low NAME-PREFIX 9"),
            (
                "verify-x509-name \"\"",
                "medium OPTION-REFUSED 9, high SERVER-NOT-VERIFIED 0",
            ),
            (
                "verify-x509-name vpn prefix",
                "medium OPTION-REFUSED 9, high SERVER-NOT-VERIFIED 0",
            ),
            ("remote-cert-eku \"TLS Web Server Authentication\"", ""),
            ("remote-cert-eku 1.3.6.1.5.5.7.3.1", ""),
            ("remote-cert-eku 1.2.3", "medium SERVER-CHECK-UNCLEAR 9"),
            ("remote-cert-ku a0", "medium SERVER-CHECK-UNCLEAR 9"),
            ("remote-cert-tls server \\", ""),
            (
                "remote-cert-tls server\\",
                "medium OPTION-REFUSED 9, high SERVER-NOT-VERIFIED 0",
            ),
            (
                "ns-cert-type server",
                "low OLD-PEER-CHECK 9, medium SERVER-CHECK-UNCLEAR 9",
            ),
            (
                "ns-cert-type server\nverify-x509-name vpn.example.net name",
                "low OLD-PEER-CHECK 9",
            ),
            (
                "verify-hash 00:11",
                "low OLD-PEER-CHECK 9, medium SERVER-CHECK-UNCLEAR 9",
            ),
            (
                "tls-verify /etc/check.sh",
                "low SCRIPT-BLOCKED 9, medium SERVER-CHECK-UNCLEAR 9",
            ),
            (
                "setenv opt --remote-cert-tls server",
                "medium OPTION-UNKNOWN 9, high SERVER-NOT-VERIFIED 0",
            ),
        ],
    );
}

#[test]
fn fingerprints_of_the_server() {
    let nothing = "medium OPTION-REFUSED 9, high SERVER-NOT-VERIFIED 0";
    check(
        checked_by,
        &[
            ("peer-fingerprint 00:11", ""),
            ("<peer-fingerprint>\n# old\n 00:11\n</peer-fingerprint>", ""),
            // OpenVPN starts with an empty list and checks nothing.
            ("<peer-fingerprint>\n# 00:11\n\n</peer-fingerprint>", nothing),
            ("peer-fingerprint \"\"", nothing),
            ("peer-fingerprint \"# 00:11\"", nothing),
            // It skips a line with one parameter too many here.
            ("setenv opt peer-fingerprint 00:11 00:22", nothing),
        ],
    );
}

#[test]
fn check_for_the_wrong_side() {
    check(
        checked_by,
        &[
            ("remote-cert-tls client", "high WRONG-PEER-KIND 9"),
            ("remote-cert-eku 1.3.6.1.5.5.7.3.2", "high WRONG-PEER-KIND 9"),
            (
                "ns-cert-type client",
                "high WRONG-PEER-KIND 9, low OLD-PEER-CHECK 9",
            ),
            (
                "verify-x509-name vpn.example.net name\nremote-cert-tls client",
                "medium WRONG-PEER-KIND 10",
            ),
            (
                "ns-cert-type server\nremote-cert-tls client",
                "low OLD-PEER-CHECK 9, high WRONG-PEER-KIND 10",
            ),
            (
                "remote-cert-tls Server",
                "medium OPTION-REFUSED 9, high SERVER-NOT-VERIFIED 0",
            ),
        ],
    );
}

#[test]
fn point_to_point() {
    let text = CLIENT.replace("client\ndev", "tls-client\ndev");
    assert_eq!(newest(&text), "");
    let text = replace(&text, "remote-cert-tls server", "");
    assert_eq!(newest(&text), "high SERVER-NOT-VERIFIED 0");
    let text = CLIENT.replace("client\ndev", "tls-server\ndev");
    assert_eq!(newest(&text), "medium WRONG-PEER-KIND 9");
}

#[test]
fn logins() {
    check(
        client,
        &[
            ("auth-user-pass", "info PASSWORD-CACHED 14"),
            ("auth-user-pass\nauth-nocache", ""),
            ("auth-user-pass login.txt\nauth-nocache", "low PASSWORD-FILE 14"),
            ("auth-user-pass username-only\nauth-nocache", ""),
            ("askpass pass.txt", "low PASSWORD-FILE 14, info PASSWORD-CACHED 14"),
            ("auth-token abc", "medium PASSWORD-IN-TEXT 14"),
            ("http-proxy proxy.example.net 8080", ""),
            ("http-proxy proxy.example.net", "medium OPTION-REFUSED 14"),
            (
                "http-proxy proxy.example.net 8080 login.txt basic",
                "medium PROXY-CLEAR-TEXT 14, low PASSWORD-FILE 14",
            ),
            (
                "http-proxy proxy.example.net 8080 auto",
                "medium PROXY-CLEAR-TEXT 14",
            ),
            ("http-proxy proxy.example.net 8080 auto-nct", ""),
            (
                "socks-proxy proxy.example.net 1080 login.txt",
                "medium PROXY-CLEAR-TEXT 14, low PASSWORD-FILE 14",
            ),
        ],
    );
}

#[test]
fn network() {
    check(
        client,
        &[
            ("redirect-gateway def1", "low IPV6-OUTSIDE 14"),
            ("redirect-gateway def1 ipv6", ""),
            ("redirect-gateway def1\nblock-ipv6", ""),
            ("pull-filter ignore route", "info PULL-FILTER 14"),
            ("float", "info FLOAT 14"),
        ],
    );
}
