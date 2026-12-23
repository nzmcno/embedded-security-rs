//! No output contains an address, a path, a token, a name or a PIN.

use embedded_sec_mender_config_audit::{audit_client, audit_connect, Findings, Source, Version};
use std::collections::BTreeSet;

const CLIENT: &str = r#"{
  "ServerURL": "http://hidden-user:hidden-pass@hidden-host.example",
  "Servers": [
    {"ServerURL": "hidden-second-host", "TenantToken": "hidden-token-2"}
  ],
  "TenantToken": "qwertzuiop.asdfghjkl",
  "ArtifactVerifyKey": "/tmp/hidden-folder/verify.pem",
  "ArtifactVerifyKeys": ["hidden-loose-key"],
  "HttpsClient": {"Key": "pkcs11:token=hidden-slot;object=k?pin-value=73914628"},
  "DeviceTypeFile": "../hidden-type",
  "RootfsPartA": "/dev/hidden-part",
  "RootfsPartB": "/dev/hidden-part",
  "DaemonLogLevel": "hidden-level",
  "DeviceTier": "hidden-tier",
  "UpdatePollIntervalSeconds": 604859731,
  "hidden-option": "hidden-value"
}"#;

const CONNECT: &str = r#"{
  "User": "root",
  "ShellCommand": "/tmp/hidden-shell",
  "ShellArguments": ["--hidden-flag"],
  "Sessions": {"ExpireAfter": 604859731},
  "Limits": {"Enabled": true, "FileTransfer": {
    "Chroot": "hidden-chroot",
    "OwnerPut": "hidden-owner",
    "MaxFileSize": 0}},
  "hidden-option": {"hidden-inner": "hidden-value"}
}"#;

/// Every run of 8 characters of the values that must not appear.
fn forbidden() -> Vec<String> {
    let mut runs = Vec::new();
    for value in [
        "hidden-user:hidden-pass@hidden-host.example",
        "hidden-second-host",
        "hidden-token-2",
        "qwertzuiop.asdfghjkl",
        "/tmp/hidden-folder/verify.pem",
        "hidden-loose-key",
        "hidden-slot",
        "73914628",
        "../hidden-type",
        "/dev/hidden-part",
        "hidden-level",
        "hidden-tier",
        "604859731",
        "hidden-option",
        "hidden-value",
        "/tmp/hidden-shell",
        "--hidden-flag",
        "hidden-chroot",
        "hidden-owner",
        "hidden-inner",
    ] {
        // All values are ASCII and in lower case.
        runs.extend((8..=value.len()).map(|end| value[end - 8..end].to_string()));
    }
    runs
}

fn output(findings: &Findings<64>) -> String {
    let mut output = format!("{findings:?}\n{findings:#?}\n");
    for finding in findings.iter() {
        output += &format!("{finding}\n{finding:?}\n{}\n", finding.kind.code());
    }
    output.to_ascii_lowercase()
}

/// Audits all texts as main and as fallback file and searches the output. Many
/// print the same, so each distinct output is searched once.
fn assert_nothing_leaks(texts: impl Iterator<Item = Vec<u8>>) {
    let mut outputs = BTreeSet::new();
    for text in texts {
        let source = Source::Text(&text);
        outputs.insert(format!("{source:?}"));
        outputs.insert(output(&audit_client(source, Source::Absent, None)));
        let version = Some(Version::NEWEST_CLIENT);
        outputs.insert(output(&audit_client(Source::Absent, source, version)));
        outputs.insert(output(&audit_connect(source, Source::Absent, None)));
    }
    assert!(!outputs.is_empty());
    let forbidden = forbidden();
    for output in &outputs {
        for run in &forbidden {
            assert!(!output.contains(run.as_str()), "{run:?} in {output:?}");
        }
    }
}

#[test]
fn intact_and_truncated() {
    for text in [CLIENT, CONNECT] {
        assert_nothing_leaks((0..=text.len()).map(|end| text.as_bytes()[..end].to_vec()));
    }
}

#[test]
fn damaged() {
    for text in [CLIENT, CONNECT] {
        let damaged = (0..text.len()).flat_map(|index| {
            [b'"', b'{', b'}', b',', b'\\', b' ', 0, 0xFF].map(|byte| {
                let mut damaged = text.as_bytes().to_vec();
                damaged[index] = byte;
                damaged
            })
        });
        assert_nothing_leaks(damaged);
    }
}

/// Each value of the outermost object under the name of another one.
#[test]
fn values_under_other_names() {
    for text in [CLIENT, CONNECT] {
        let names: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("  \""))
            .filter_map(|line| line.split_once("\": "))
            .map(|(name, _)| name)
            .collect();
        assert!(names.len() > 5);
        let texts = names.iter().flat_map(|from| {
            names.iter().map(move |to| {
                let (from, to) = (format!("\n  \"{from}\": "), format!("\n  \"{to}\": "));
                text.replace(&from, &to).into_bytes()
            })
        });
        assert_nothing_leaks(texts);
    }
}
