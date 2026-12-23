//! Whom a server lets in, and what it sends to clients.

mod common;

use common::{check, newest, replace, server, SERVER};

#[test]
fn certificates_and_passwords() {
    check(
        server,
        &[
            (
                "verify-client-cert none",
                "medium CLIENT-CERT-OPTIONAL 15, medium CONFLICT 15",
            ),
            (
                "verify-client-cert optional\nplugin /usr/lib/login.so",
                "medium CLIENT-CERT-OPTIONAL 15, low CODE 16",
            ),
            ("verify-client-cert maybe", "medium OPTION-REFUSED 15"),
            (
                "verify-client-cert none\nmanagement-client-auth",
                "medium CLIENT-CERT-OPTIONAL 15",
            ),
            ("client-cert-not-required", "medium OPTION-VERSION 15"),
            (
                "auth-user-pass-verify /etc/login.sh via-file\nscript-security 2",
                "low SCRIPT 15",
            ),
            (
                "auth-user-pass-verify /etc/login.sh via-env\nscript-security 3",
                "low SCRIPT 15, medium PASSWORD-ENV 15, medium PASSWORD-ENV 16",
            ),
            ("auth-user-pass-verify /etc/login.sh", "medium OPTION-REFUSED 15"),
            ("auth-user-pass-optional", "medium PASSWORD-OPTIONAL 15"),
            (
                "verify-client-cert none\nplugin /usr/lib/login.so\nauth-user-pass-optional",
                "medium CLIENT-CERT-OPTIONAL 15, low CODE 16, high PASSWORD-OPTIONAL 17",
            ),
            ("username-as-common-name", "info NAME-FROM-LOGIN 15"),
            ("duplicate-cn", "low DUPLICATE-CN 15"),
            ("auth-gen-token", "low TOKEN-NO-EXPIRY 15"),
            ("auth-gen-token 0", "low TOKEN-NO-EXPIRY 15"),
            ("auth-gen-token 3600", ""),
            ("remote-cert-tls client", ""),
            ("remote-cert-tls server", "medium WRONG-PEER-KIND 15"),
            ("crl-verify crls dir", "low REPLACED 10>15"),
        ],
    );
}

#[test]
fn missing_parts() {
    let without = |line| newest(&replace(SERVER, line, ""));
    assert_eq!(without("crl-verify crl.pem"), "low NO-CRL 0");
    assert_eq!(without("tls-crypt tc.key"), "low NO-CONTROL-KEY 0");
    assert_eq!(without("ca ca.crt"), "medium CONFLICT 0");
}

#[test]
fn control_keys() {
    let with = |line| newest(&replace(SERVER, "tls-crypt tc.key", line));
    assert_eq!(with("tls-auth ta.key\n"), "info NO-KEY-DIRECTION 11");
    assert_eq!(with("tls-auth ta.key 0\n"), "");
    assert_eq!(with("tls-auth ta.key 2\n"), "medium OPTION-REFUSED 11");
    assert_eq!(with("tls-auth ta.key\nkey-direction 0\n"), "");
    assert_eq!(server("tls-auth ta.key 0"), "medium CONFLICT 15>11");
    // A server may accept both for a time of change.
    assert_eq!(server("tls-crypt-v2 tc2.key"), "");
}

#[test]
fn pushed_options() {
    check(
        server,
        &[
            ("push \"route 198.51.100.0 255.255.255.0\"", ""),
            ("push \"redirect-gateway def1\"", "low IPV6-OUTSIDE 15"),
            ("push \"redirect-gateway def1 ipv6\"", ""),
            ("push \"redirect-gateway def1\"\npush block-ipv6", ""),
            ("redirect-gateway ipv6", "medium CONFLICT 15"),
            ("push comp-lzo", "medium COMPRESSION 15"),
            ("push \"comp-lzo no\"", ""),
            ("push \"cipher none\"", "high NO-ENCRYPTION 15"),
            ("push \"remote-cert-tls server\"", "medium PUSH-REFUSED 15"),
            ("push \"dhcp-option DNS 192.0.2.1,float\"", "medium PUSH-REFUSED 15"),
            ("push foo", "low OPTION-UNKNOWN 15"),
            ("push route", "medium OPTION-REFUSED 15"),
            ("push \"echo \\\"x\\\"\"", "low NOT-JUDGED 15"),
        ],
    );
}

#[test]
fn network() {
    check(
        server,
        &[
            ("client-to-client", "low CLIENT-TO-CLIENT 15"),
            ("port-share 127.0.0.1 443", "low PORT-SHARE 15"),
        ],
    );
}
