//! No output contains a part of a name, host, path, argument or other value.

use embedded_sec_sudoers_audit::{
    audit_doas, audit_sudoers, File, Findings, Policy, Program,
};
use std::collections::BTreeSet;

const SUDOERS: &str = r#"Defaults secure_path=/tmp/kitchen-tools:/usr/bin, wrong_option_name
Defaults:marguerite !authenticate, env_keep += "LD_PRELOAD BLUE_MOUNTAIN"
User_Alias GARDENERS = marguerite, %night-shift : GARDENERS = theodora
Cmnd_Alias CLEANING = /home/holiday/sweeper, !/bin/su
GARDENERS warehouse-seven = (librarian) NOPASSWD: SETENV: CLEANING, /usr/bin/vi /srv/customer-area
marguerite ALL = CHROOT=/tmp/cellar-stairs /opt/converter --password=correct-horse-battery
ALL ALL = /opt/upload.sh ftp\://printer\:opensesame@storage.example/, NOWHERE_TO_FIND
theodora ALL = barefoot-helper
@include /etc/additional-snippets
@includedir /tmp/pantry-shelf
"#;

const DOAS: &str = r#"deny marguerite cmd "/bin/night watch"
permit nopass keepenv setenv { LD_PRELOAD=$HIDDEN_DOOR SECRET_WORD=opensesame } marguerite
permit :night-shift as librarian cmd barefoot-helper args --password correct-horse-battery *
permit theodora cmd /tmp/kitchen-tools
"#;

const VALUES: [&str; 26] = [
    "kitchen-tools",
    "wrong_option_name",
    "marguerite",
    "BLUE_MOUNTAIN",
    "GARDENERS",
    "night-shift",
    "theodora",
    "CLEANING",
    "holiday/sweeper",
    "warehouse-seven",
    "librarian",
    "customer-area",
    "cellar-stairs",
    "opt/converter",
    "correct-horse-battery",
    "upload.sh",
    "opensesame",
    "storage.example",
    "NOWHERE_TO_FIND",
    "barefoot-helper",
    "additional-snippets",
    "pantry-shelf",
    "HIDDEN_DOOR",
    "SECRET_WORD",
    "night watch",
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

fn output(findings: &Findings<96>) -> String {
    let mut output = format!("{findings:?}\n");
    for finding in findings.iter() {
        output += &format!("{finding}\n{finding:?}\n{}\n", finding.kind.code());
    }
    output
}

/// Audits all texts as both kinds of file and searches the output. Many give the same
/// one, which is searched once.
fn assert_nothing_leaks(texts: impl Iterator<Item = Vec<u8>>) {
    let policy = Policy::new(Program::Unknown)
        .with_administrators(&["theodora"])
        .with_shared_groups(&["night-shift"]);
    let mut outputs = BTreeSet::new();
    for text in texts {
        let files = [File::new("/etc/name-of-the-text", &text)];
        outputs.insert(format!("{files:?}\n{policy:?}"));
        outputs.insert(output(&audit_sudoers(&files, &policy)));
        outputs.insert(output(&audit_doas(&text, &policy)));
    }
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
    for text in [SUDOERS.as_bytes(), DOAS.as_bytes()] {
        assert_nothing_leaks((0..=text.len()).map(|end| text[..end].to_vec()));
        // Texts that begin in the middle of a value.
        assert_nothing_leaks((0..text.len()).map(|start| text[start..].to_vec()));
    }
}

#[test]
fn damaged() {
    for text in [SUDOERS.as_bytes(), DOAS.as_bytes()] {
        for byte in [b'\n', b' ', b'#', b'=', b':', b',', b'(', b'!', b'"', b'\\', 0, 0xFF] {
            assert_nothing_leaks((0..text.len()).map(|index| {
                let mut damaged = text.to_vec();
                damaged[index] = byte;
                damaged
            }));
        }
    }
}
