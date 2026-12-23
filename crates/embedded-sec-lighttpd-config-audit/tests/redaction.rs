//! No output contains a part of a name, address, path, realm or other value.

use embedded_sec_lighttpd_config_audit::{audit, File, Findings, Policy};
use std::collections::BTreeSet;

const CONFIG: &str = r#"var.workdir = "/srv/customer-area"
server.modules = ("mod_webdav", "mod_cgi", "mod_fastcgi", "mod_of_the_vendor", "mod_status")
server.bind = "203.0.113.77"
server.tag = "lighttpd/1.4 kitchen-camera"
server.document-root = "/tmp/holiday-pictures"
unknown.setting-of-vendor = "surprise-text"
auth.backend.ldap.hostname = "ldap-room.headquarters.example"
auth.backend.ldap.bind-pw = "correct-horse-battery"
auth.require = ("/private-corner" => ("method" => "digest", "realm" => "Blue Mountain Lodge",
  "require" => "user=marguerite", "nonce_secret" => "FEDCBA9876543210"))
extforward.forwarder = ("203.0.113.88" => "believed", "all" => "believed")
$HTTP["host"] =~ "^intranet\.example" {
  webdav.activate = "enable"
  cgi.assign = (".xyz" => "/tmp/converter-tool", "" => "")
}
$REQUEST_HEADER["X-Secret-Door"] == "opensesame" { url.access-deny = (".hidden-suffix") }
$SERVER["socket"] == "printer-room:8443" { ssl.engine = "enable"
  ssl.pemfile = "/tmp/holiday-pictures/server-key.pem" }
fastcgi.server = (".abc" => (("host" => "upstream-box.provider.example", "port" => 9000)))
setenv.add-response-header = ("X-Building" => "warehouse-seven")
include "additional-snippets.conf"
include_shell "/usr/sbin/generate-values"
"#;

const VALUES: [&str; 30] = [
    "customer-area",
    "mod_of_the_vendor",
    "203.0.113",
    "kitchen-camera",
    "holiday-pictures",
    "setting-of-vendor",
    "surprise-text",
    "ldap-room.headquarters",
    "correct-horse-battery",
    "private-corner",
    "Blue Mountain Lodge",
    "marguerite",
    "FEDCBA9876543210",
    "believed",
    "intranet",
    "converter-tool",
    "X-Secret-Door",
    "opensesame",
    "hidden-suffix",
    "printer-room",
    "server-key.pem",
    "upstream-box.provider",
    "X-Building",
    "warehouse-seven",
    "additional-snippets",
    "generate-values",
    "policy-outside",
    "policy-inside",
    "198.51.100.55",
    "name-of-the-text",
];

/// Every run of 8 characters of the values.
fn forbidden() -> Vec<&'static str> {
    // All values are ASCII.
    VALUES
        .into_iter()
        .flat_map(|value| (8..=value.len()).map(move |end| &value[end - 8..end]))
        .collect()
}

fn output(files: &[File<'_>], findings: &Findings<96>, policy: &Policy<'_>) -> String {
    let mut output = format!("{files:?}\n{findings:?}\n{policy:?}\n");
    for finding in findings.iter() {
        output += &format!("{finding}\n{finding:?}\n{}\n", finding.kind.code());
    }
    output
}

/// Audits all texts and searches the output. Many give the same one, which is
/// searched once.
fn assert_nothing_leaks(texts: impl Iterator<Item = Vec<u8>>) {
    let policy = Policy::new(&["policy-outside0", "198.51.100.55"], &["policy-inside0"]);
    let outputs: BTreeSet<String> = texts
        .map(|text| {
            let files = [File::new("name-of-the-text.conf", &text)];
            output(&files, &audit(&files, &policy), &policy)
        })
        .collect();
    assert!(!outputs.is_empty());
    let forbidden = forbidden();
    for output in &outputs {
        for run in &forbidden {
            assert!(!output.contains(run), "{run:?} in {output:?}");
        }
    }
}

#[test]
fn intact_and_truncated() {
    let text = CONFIG.as_bytes();
    assert_nothing_leaks((0..=text.len()).map(|end| text[..end].to_vec()));
    // Texts that begin in the middle of a value.
    assert_nothing_leaks((0..text.len()).map(|start| text[start..].to_vec()));
}

#[test]
fn damaged() {
    for byte in [b'\n', b' ', b'#', b'=', b'(', b')', b'}', b'"', b'\\', 0, 0xFF] {
        assert_nothing_leaks((0..CONFIG.len()).map(|index| {
            let mut damaged = CONFIG.as_bytes().to_vec();
            damaged[index] = byte;
            damaged
        }));
    }
}
