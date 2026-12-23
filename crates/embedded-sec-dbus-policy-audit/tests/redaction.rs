//! No output contains a name, an account, a path, an address, a comment or the name
//! of a file.

use embedded_sec_dbus_policy_audit::{audit_files, Bus, ConfigFile, Findings};
use std::collections::BTreeSet;

const TEXT: &str = r#"<?xml version="1.0"?>
<!-- comment-about-customer password=hidden-secret-1 <deny own="hidden.comment"/> -->
<busconfig hidden-extra="hidden-value-1">
  <type>session</type>
  <user>hidden-account</user>
  <listen>tcp:host=hidden-host.example,port=7391</listen>
  <listen>hidden-transport:x</listen>
  <auth>hidden-proof</auth>
  <include>/tmp/hidden/include.conf</include>
  <servicehelper>/tmp/hidden/helper</servicehelper>
  <limit name="hidden-limit">73914628</limit>
  <limit name="auth_timeout">hidden-number</limit>
  <hidden-thing>hidden-text-1</hidden-thing>
  <policy user="hidden-user">
    <deny own="com.hidden.Service"/>
    <allow own="com.hidden.Service"/>
    <allow own_prefix="hidden"/>
    hidden-text-2
  </policy>
  <policy at_console="hidden-seat">
    <allow send_interface="com.hidden.Surface" send_member="HiddenMember"/>
    <allow send_path="/hidden/path" send_type="hidden-type" eavesdrop="true"/>
    <allow send_destination="&hidden-entity;"/>
  </policy>
</busconfig>
"#;

/// Every run of 8 characters of the values that must not appear. No run may be a
/// part of a code, a message or a name of this crate.
fn forbidden() -> Vec<String> {
    let mut runs = Vec::new();
    for value in [
        "comment-about-customer",
        "hidden-secret-1",
        "hidden.comment",
        "hidden-extra",
        "hidden-value-1",
        "hidden-account",
        "hidden-host.example",
        "hidden-transport",
        "hidden-proof",
        "/tmp/hidden/include.conf",
        "/tmp/hidden/helper",
        "hidden-limit",
        "73914628",
        "hidden-number",
        "hidden-thing",
        "hidden-text-1",
        "hidden-text-2",
        "hidden-user",
        "com.hidden.service",
        "hidden-seat",
        "com.hidden.surface",
        "hiddenmember",
        "/hidden/path",
        "hidden-type",
        "hidden-entity",
        "/etc/hidden-file.conf",
    ] {
        // All values are ASCII and in lower case, like the output that is searched.
        runs.extend((8..=value.len()).map(|end| value[end - 8..end].to_string()));
    }
    runs
}

fn output(text: &[u8], bus: Bus) -> String {
    let files = [
        ConfigFile::new("/etc/hidden-file.conf", text),
        ConfigFile::new("/etc/hidden-file.conf~", text),
    ];
    let findings: Findings<64> = audit_files(&files, bus);
    let mut output = format!("{files:?}\n{findings:?}\n{findings:#?}\n");
    for finding in findings.iter() {
        output += &format!("{finding}\n{finding:?}\n{}\n", finding.kind.code());
    }
    output.to_ascii_lowercase()
}

/// Many texts print the same, so each distinct output is searched once.
fn assert_nothing_leaks(texts: impl Iterator<Item = Vec<u8>>) {
    let mut outputs = BTreeSet::new();
    for text in texts {
        outputs.insert(output(&text, Bus::System));
        outputs.insert(output(&text, Bus::Session));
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
        [b'\n', b'=', b'"', b'<', b'>', b'&', b' ', 0xFF].map(|byte| {
            let mut damaged = TEXT.as_bytes().to_vec();
            damaged[index] = byte;
            damaged
        })
    });
    assert_nothing_leaks(damaged);
}

#[test]
fn values_under_other_names() {
    let names = [
        "own", "own_prefix", "user", "group", "send_interface", "send_member", "send_path",
        "send_type", "send_destination", "send_destination_prefix", "receive_sender",
        "eavesdrop", "context", "at_console", "name", "max_fds", "log",
    ];
    let texts = names.iter().flat_map(|from| {
        names.iter().map(move |to| {
            TEXT.replace(&format!(" {from}=\""), &format!(" {to}=\""))
                .into_bytes()
        })
    });
    assert_nothing_leaks(texts);
}
