//! No output contains a user name, an address, a path or a comment.

use embedded_sec_sshd_config_audit::{audit, Findings, Input, OpenSshVersion};
use std::collections::BTreeSet;

const TEXT: &str = "# comment-about-the-customer
Inventedkeyword hidden-value-1
Port hidden-service
ListenAddress gateway.example.net
Banner \"/srv/hidden/banner
AllowUsers alice-hidden,bob *@198.51.100.77
AuthorizedKeysFile /srv/hidden/keys/all
Ciphers hidden-cipher,3des-cbc
PermitRootLogin hidden-value-2
Match User alice-hidden Address 198.51.100.77
PasswordAuthentication yes
Include /srv/hidden/more.conf
Match Hidden-criterion alice-hidden
UsePAM no
";

/// Every run of 8 characters of the values that must not appear.
fn forbidden() -> Vec<String> {
    let mut runs = Vec::new();
    for value in [
        "comment-about-the-customer",
        "Inventedkeyword",
        "hidden-value",
        "hidden-service",
        "gateway.example.net",
        "/srv/hidden/banner",
        "/srv/hidden/keys/all",
        "/srv/hidden/more.conf",
        "alice-hidden",
        "198.51.100.77",
        "hidden-cipher",
        "Hidden-criterion",
    ] {
        // All values are ASCII.
        runs.extend((8..=value.len()).map(|end| value[end - 8..end].to_ascii_lowercase()));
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
        for input in [Input::File, Input::Effective] {
            let version = Some(OpenSshVersion::new(8, 1));
            outputs.insert(output(&audit(&text, input, version)));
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

#[test]
fn intact_and_truncated() {
    assert_nothing_leaks((0..=TEXT.len()).map(|end| TEXT.as_bytes()[..end].to_vec()));
}

#[test]
fn damaged() {
    let damaged = (0..TEXT.len()).flat_map(|index| {
        [b'\n', b'=', b'#', b'"', b',', b' ', 0, 0xFF].map(|byte| {
            let mut damaged = TEXT.as_bytes().to_vec();
            damaged[index] = byte;
            damaged
        })
    });
    assert_nothing_leaks(damaged);
}

#[test]
fn values_under_other_keywords() {
    let names: Vec<&str> = TEXT.lines().skip(1).filter_map(|line| line.split(' ').next()).collect();
    let texts = names.iter().flat_map(|from| {
        names
            .iter()
            .map(move |to| TEXT.replace(&format!("\n{from} "), &format!("\n{to} ")).into_bytes())
    });
    assert_nothing_leaks(texts);
}
