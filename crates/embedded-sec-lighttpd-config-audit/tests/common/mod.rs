//! Findings as short texts, to compare with lists written by hand.

// Each test file uses a part of this module.
#![allow(dead_code)]

use embedded_sec_lighttpd_config_audit::{audit, File, Findings, Policy, Version};

/// A quiet configuration for HTTPS on all addresses, with a second text. Order of the
/// modules: access, redirect, auth, setenv, TLS.
pub const BASE: &str = r#"server.modules = ("mod_access", "mod_redirect", "mod_auth", "mod_setenv")
server.modules += ("mod_openssl")
server.username = "www"
server.tag = ""
server.max-request-size = 1024
server.follow-symlink = "disable"
url.access-deny = ("~", ".inc")
ssl.engine = "enable"
ssl.pemfile = "/etc/ssl/web.pem"
setenv.add-response-header = ("Strict-Transport-Security" => "max-age=31536000")
include "case.conf"
"#;

/// The findings of `BASE` alone.
const COMMON: [&str; 2] = ["low LTD-LISTEN-OUTSIDE -", "info LTD-AUTH-NONE -"];

const NAMES: [&str; 3] = [
    "/etc/lighttpd/lighttpd.conf",
    "/etc/lighttpd/case.conf",
    "/etc/lighttpd/third.conf",
];

/// The newest version.
pub const POLICY: Policy<'static> =
    Policy::new(&["198.51.100.1"], &["192.168.1.1"]).with_version(Version::new(1, 4, 85));

pub fn version(patch: u8) -> Policy<'static> {
    POLICY.with_version(Version::new(1, 4, patch))
}

/// Up to three texts, with the names above.
pub fn run(texts: &[&str], policy: &Policy<'_>) -> Findings<64> {
    let files: Vec<File<'_>> = NAMES
        .iter()
        .zip(texts)
        .map(|(name, text)| File::new(name, text.as_bytes()))
        .collect();
    let findings = audit(&files, policy);
    assert_eq!(findings.dropped(), 0);
    findings
}

/// For example `high LTD-SYNTAX 1:2`: severity, code, index of the file and line. `-`
/// if there is no place.
pub fn list(texts: &[&str], policy: &Policy<'_>) -> Vec<String> {
    run(texts, policy)
        .iter()
        .map(|finding| {
            let place = match finding.place {
                Some(place) => format!("{}:{}", place.file, place.line),
                None => String::from("-"),
            };
            format!("{} {} {place}", finding.severity, finding.kind.code())
        })
        .collect()
}

/// Audits a text that `BASE` includes and compares the findings, without those of
/// `BASE`.
#[track_caller]
pub fn check_with(policy: &Policy<'_>, text: &str, expected: &[&str]) {
    let mut findings = list(&[BASE, text], policy);
    findings.retain(|finding| !COMMON.contains(&finding.as_str()));
    assert_eq!(findings, expected, "{text}");
}

#[track_caller]
pub fn check(text: &str, expected: &[&str]) {
    check_with(&POLICY, text, expected);
}
