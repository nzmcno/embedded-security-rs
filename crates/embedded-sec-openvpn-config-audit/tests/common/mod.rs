//! Two configurations without findings for OpenVPN 2.7, and a short form of findings.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_openvpn_config_audit::{audit, Findings, Version};

/// 13 lines, without findings for 2.7.
pub const CLIENT: &str = "client
dev tun
proto udp
remote vpn.example.net 1194
nobind
ca ca.crt
cert client.crt
key client.key
remote-cert-tls server
tls-crypt tc.key
user example-vpn
group example-vpn
persist-tun
";

/// 14 lines, without findings for 2.7.
pub const SERVER: &str = "port 1194
proto udp
dev tun
topology subnet
server 192.0.2.0 255.255.255.0
ca ca.crt
cert server.crt
key server.key
dh none
crl-verify crl.pem
tls-crypt tc.key
user example-vpn
group example-vpn
persist-tun
";

/// Audits with ample capacity.
pub fn audit_text(text: &str, version: Option<Version>) -> Findings<128> {
    let findings = audit(text.as_bytes(), version);
    assert_eq!(findings.dropped(), 0);
    findings
}

/// Severity, code without `OVPN-`, and line of each finding, line 0 if there is none.
/// `>` precedes the related line and `*` the number of places.
pub fn found<const N: usize>(findings: &Findings<N>) -> String {
    let texts: Vec<String> = findings
        .iter()
        .map(|finding| {
            let code = finding.kind.code().trim_start_matches("OVPN-");
            let mut text = format!("{} {code} {}", finding.severity, finding.line.unwrap_or(0));
            if let Some(related) = finding.related {
                text += &format!(">{related}");
            }
            if finding.count > 1 {
                text += &format!("*{}", finding.count);
            }
            text
        })
        .collect();
    texts.join(", ")
}

/// Findings of a text for 2.7.
pub fn newest(text: &str) -> String {
    found(&audit_text(text, Some(Version::V2_7)))
}

/// Findings for 2.7 with these lines after [`CLIENT`], from line 14 on.
pub fn client(lines: &str) -> String {
    newest(&format!("{CLIENT}{lines}\n"))
}

/// Findings for 2.7 with these lines after [`SERVER`], from line 15 on.
pub fn server(lines: &str) -> String {
    newest(&format!("{SERVER}{lines}\n"))
}

/// `text` with one line, given without its end, replaced.
pub fn replace(text: &str, line: &str, by: &str) -> String {
    let line = format!("{line}\n");
    assert_eq!(text.matches(&line).count(), 1);
    text.replace(&line, by)
}

/// Compares the findings of several lines.
pub fn check(findings: fn(&str) -> String, expected: &[(&str, &str)]) {
    for (lines, expected) in expected {
        assert_eq!(findings(lines), *expected, "{lines}");
    }
}

/// The header of a private key. Split, so that nobody takes this file for one with keys.
pub fn key_header(kind: &str) -> String {
    let begin = concat!("-----BEG", "IN ");
    let end = concat!("PRIVATE", " KEY-----");
    format!("{begin}{kind}{end}\n")
}
