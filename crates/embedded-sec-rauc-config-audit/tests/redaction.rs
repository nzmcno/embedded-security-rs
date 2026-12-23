//! No output contains a path, a name, a PIN or a comment.

use embedded_sec_rauc_config_audit::{audit_config, audit_manifest, Findings, RaucVersion};
use std::collections::BTreeSet;

const CONFIG: &str = "# comment-about-customer
[system]
compatible=hidden-board-name
bootloader=custom
min-bundle-version=7.7.7-hidden-pre
invented-key=hidden-value-1

[keyring]
path=/srv/hidden/keyring.pem
allowed-signer-cns=Hidden Signer;*

[encryption]
key=pkcs11:token=hidden-token;object=k?pin-value=73914628

[streaming]
tls-ca=https://hidden-user:hidden-pass@hidden.example/

[handlers]
bootloader-custom-backend=/tmp/hidden/backend

[slot.hidden-class.0]
device=/dev/hidden-device
bootname=hidden-start-name
parent=hidden-parent.0

[invented-group]
";

const MANIFEST: &str = "[update]
compatible=hidden-board-name
version=hidden-release

[bundle]
format=crypt
crypt-key=7391462873914628

[hooks]
filename=hidden-hook.sh
hooks=install-check;hidden-hook

[image.hidden-class]
filename=hidden/image.ext4
";

/// Every run of 8 characters of the values that must not appear.
fn forbidden() -> Vec<String> {
    let mut runs = Vec::new();
    for value in [
        "comment-about-customer",
        "hidden-board-name",
        "7.7.7-hidden-pre",
        "invented-key",
        "hidden-value-1",
        "/srv/hidden/keyring.pem",
        "hidden signer",
        "hidden-token",
        "73914628",
        "7391462873914628",
        "hidden-user:hidden-pass@hidden.example",
        "/tmp/hidden/backend",
        "hidden-class",
        "/dev/hidden-device",
        "hidden-start-name",
        "hidden-parent.0",
        "invented-group",
        "hidden-release",
        "hidden-hook.sh",
        "hidden/image.ext4",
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

/// Audits all texts and searches the output. Many print the same, so each
/// distinct output is searched once.
fn assert_nothing_leaks(texts: impl Iterator<Item = Vec<u8>>) {
    let mut outputs = BTreeSet::new();
    for text in texts {
        let version = Some(RaucVersion::new(1, 8, 0));
        outputs.insert(output(&audit_config(&text, version)));
        outputs.insert(output(&audit_manifest(&text, version)));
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
    for text in [CONFIG, MANIFEST] {
        assert_nothing_leaks((0..=text.len()).map(|end| text.as_bytes()[..end].to_vec()));
    }
}

#[test]
fn damaged() {
    for text in [CONFIG, MANIFEST] {
        let damaged = (0..text.len()).flat_map(|index| {
            [b'\n', b'=', b'#', b'[', b'\\', b' ', 0, 0xFF].map(|byte| {
                let mut damaged = text.as_bytes().to_vec();
                damaged[index] = byte;
                damaged
            })
        });
        assert_nothing_leaks(damaged);
    }
}

#[test]
fn values_under_other_keys() {
    for text in [CONFIG, MANIFEST] {
        let names: Vec<&str> = text
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(name, _)| name)
            .collect();
        let texts = names.iter().flat_map(|from| {
            names.iter().map(move |to| {
                text.replace(&format!("\n{from}="), &format!("\n{to}="))
                    .into_bytes()
            })
        });
        assert_nothing_leaks(texts);
    }
}
