//! Data channel, control channel, and defaults that depend on the version.

mod common;

use common::{audit_text, check, found, newest, server, SERVER};
use embedded_sec_openvpn_config_audit::Version;

/// Findings with these lines after the server, from line 15 on.
fn with(lines: &str, version: Option<Version>) -> String {
    found(&audit_text(&format!("{SERVER}{lines}\n"), version))
}

#[test]
fn ciphers() {
    check(
        server,
        &[
            ("cipher none", "high NO-ENCRYPTION 15"),
            ("cipher BF-CBC", "medium SMALL-BLOCKS 15"),
            ("cipher AES-256-CBC", ""),
            ("cipher example", "medium NOT-JUDGED 15"),
            ("cipher \"\"", "medium OPTION-REFUSED 15"),
            ("data-ciphers DEFAULT:AES-256-CBC", ""),
            ("data-ciphers AES-256-GCM:?none", "high NO-ENCRYPTION 15"),
            (
                "ncp-ciphers AES-256-GCM:BF-CBC:DES-CBC:example",
                "medium SMALL-BLOCKS 15, medium NOT-JUDGED 15",
            ),
            ("data-ciphers-fallback DES-EDE3-CBC", "medium SMALL-BLOCKS 15"),
            ("auth none", "high NO-AUTHENTICATION 15"),
            ("auth MD5", "low WEAK-DIGEST 15"),
            ("auth SHA256", ""),
            ("auth example", "medium NOT-JUDGED 15"),
        ],
    );
}

#[test]
fn defaults_by_version() {
    let persist = "low NOT-PERSISTENT 12";
    let tls = format!("low TLS-DEFAULT 0, {persist}");
    let cipher = format!("medium OLD-DEFAULT-CIPHER 0, {tls}");
    assert_eq!(with("", None), cipher);
    assert_eq!(with("", Some(Version::V2_4)), cipher);
    assert_eq!(with("", Some(Version::V2_5)), tls);
    assert_eq!(with("", Some(Version::V2_6)), persist);
    assert_eq!(with("", Some(Version::V2_7)), "");

    // 2.4 would not start with `data-ciphers`, unless it may ignore it.
    assert_eq!(with("data-ciphers AES-256-GCM", None), tls);
    assert_eq!(
        with("data-ciphers AES-256-GCM\nignore-unknown-option data-ciphers", None),
        format!("low IGNORES-UNKNOWN 16, {cipher}")
    );
    assert_eq!(with("setenv opt data-ciphers AES-256-GCM", None), cipher);
    // No version has both options.
    assert_eq!(
        with("ncp-disable\ncompat-mode 2.6.0", None),
        format!("low NEGOTIATION-OFF 15, low COMPAT-MODE 16, {cipher}")
    );
}

#[test]
fn compression() {
    let tls = "low TLS-DEFAULT 0, low NOT-PERSISTENT 12";
    let cipher = format!("medium OLD-DEFAULT-CIPHER 0, {tls}");
    assert_eq!(with("comp-lzo", None), format!("medium COMPRESSION 15, {cipher}"));
    assert_eq!(
        with("compress lz4-v2", Some(Version::V2_5)),
        format!("low COMPRESSION 15, {tls}")
    );
    assert_eq!(
        with("allow-compression yes", Some(Version::V2_5)),
        format!("medium COMPRESSION 15, {tls}")
    );
    check(
        server,
        &[
            ("comp-lzo", "low COMPRESSION 15"),
            ("comp-lzo no", ""),
            ("comp-lzo maybe", "medium OPTION-REFUSED 15"),
            ("compress", ""),
            ("compress stub-v2", ""),
            ("compress migrate", ""),
            ("allow-compression yes", "low COMPRESSION 15"),
            ("allow-compression asym", "low COMPRESSION 15"),
            ("allow-compression no", ""),
        ],
    );
}

#[test]
fn removed_protections() {
    let rest = "low NOT-PERSISTENT 12";
    assert_eq!(
        with("no-replay", Some(Version::V2_6)),
        format!("medium PROTECTION-OFF 15, {rest}")
    );
    assert_eq!(server("no-replay"), "medium OPTION-VERSION 15");
    check(
        server,
        &[
            (
                "compat-mode 2.3.6",
                "medium COMPAT-MODE 15, medium OLD-DEFAULT-CIPHER 0",
            ),
            (
                "compat-mode 2.3.6-I001",
                "medium COMPAT-MODE 15, medium OLD-DEFAULT-CIPHER 0",
            ),
            ("compat-mode 0.0.0", ""),
            ("compat-mode 2.5.0", "low COMPAT-MODE 15"),
            ("compat-mode old", "medium OPTION-REFUSED 15"),
            ("reneg-sec 0", "low NO-KEY-RENEWAL 15"),
            ("reneg-sec 3600", ""),
        ],
    );
}

#[test]
fn tls() {
    check(
        server,
        &[
            ("tls-version-min 1.0", "medium OLD-TLS 15"),
            ("tls-version-min 1.2 or-highest", ""),
            ("tls-version-min 1.0 or-highest", "medium OLD-TLS 15"),
            ("tls-version-min 1.4 or-highest", ""),
            ("tls-version-min 1.4", "medium OPTION-REFUSED 15"),
            ("tls-version-max 1.1", "medium OLD-TLS 15"),
            ("tls-cipher DEFAULT:!EXP", "low NOT-JUDGED 15"),
            ("tls-cipher ALL", "medium WEAK-TLS-CIPHER 15"),
            ("tls-ciphersuites TLS_SHA256_SHA256", "medium WEAK-TLS-CIPHER 15"),
            ("tls-cert-profile insecure", "medium WEAK-CERTIFICATES 15"),
            ("tls-cert-profile preferred", ""),
            ("providers legacy default", "medium LEGACY-PROVIDER 15"),
            ("providers example default", "low CODE 15"),
        ],
    );
}

#[test]
fn static_key() {
    let text = "dev tun
remote vpn.example.net
ifconfig 192.0.2.1 192.0.2.2
secret static.key
user example-vpn
group example-vpn
persist-tun
";
    let key = "medium STATIC-KEY 4";
    assert_eq!(newest(text), format!("{key}, medium OLD-DEFAULT-CIPHER 0"));
    assert_eq!(newest(&format!("{text}cipher AES-256-CBC\n")), key);
    assert_eq!(newest(&format!("{text}tls-client\n")), format!("{key}, medium ROLE-UNCLEAR 0"));
}
