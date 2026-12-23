//! No output contains a part of a name, address, path or other value.

use embedded_sec_smb_config_audit::{audit, Findings, Policy, Program, Version};
use std::collections::BTreeSet;

const CONFIG: &str = "[global]
workgroup = HEADQUARTERS
netbios name = PRIVATE-SERVER
interfaces = private-lan0 203.0.113.77/24
bind interfaces only = surprise-value
hosts allow = 203.0.113.88 laptop-of-someone
server min protocol = strange-dialect
ntlm auth = secret-choice
map to guest = unheard-of-mapping
guest account = guest-person
passdb backend = ldapsam:ldap://intranet.example/
ldap ssl = off
smb ports = 12345678
include = /srv/more-snippets/%m
unknown-setting = unknown-value
module-name:option-name = module-value
check password script = /tmp/program-name %u secret-argument
[secret-share]
path = /srv/customer-files/%U
valid users = first-person, @some-group
force user = other-person
guest ok = perhaps-yes
create mask = 07777777
writable = yes # comment-text
broken-line-in-between
[unfinished-section
[secret-share]
path = relative/directory
";

const VALUES: [&str; 32] = [
    "HEADQUARTERS",
    "PRIVATE-SERVER",
    "private-lan",
    "203.0.113",
    "surprise-value",
    "laptop-of-someone",
    "strange-dialect",
    "secret-choice",
    "unheard-of-mapping",
    "guest-person",
    "intranet.example",
    "12345678",
    "/srv/more-snippets",
    "unknown-setting",
    "unknown-value",
    "module-name",
    "option-name",
    "module-value",
    "/tmp/program-name",
    "secret-argument",
    "secret-share",
    "/srv/customer-files",
    "first-person",
    "some-group",
    "other-person",
    "perhaps-yes",
    "07777777",
    "comment-text",
    "broken-line-in-between",
    "unfinished-section",
    "policy-outside",
    "policy-inside",
];

/// Every run of 8 characters of the values.
fn forbidden() -> Vec<&'static str> {
    // All values are ASCII.
    VALUES
        .into_iter()
        .flat_map(|value| (8..=value.len()).map(move |end| &value[end - 8..end]))
        .collect()
}

fn output(findings: &Findings<96>, policy: &Policy<'_>) -> String {
    let mut output = format!("{findings:?}\n{policy:?}\n");
    for finding in findings.iter() {
        output += &format!("{finding}\n{finding:?}\n{}\n", finding.kind.code());
    }
    output
}

/// Audits all texts for both programs and searches the output. Many give the same
/// one, which is searched once.
fn assert_nothing_leaks(texts: impl Iterator<Item = Vec<u8>>) {
    let policies = [
        Program::Samba(None),
        Program::Samba(Some(Version::new(4, 20, 0))),
        Program::Ksmbd(None),
    ]
    .map(|program| Policy::new(program, &["policy-outside0"], &["policy-inside0"]));
    let mut outputs = BTreeSet::new();
    for text in texts {
        for policy in &policies {
            outputs.insert(output(&audit(&text, policy), policy));
        }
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
    let text = CONFIG.as_bytes();
    assert_nothing_leaks((0..=text.len()).map(|end| text[..end].to_vec()));
    // Lines that begin in the middle of a value.
    assert_nothing_leaks((0..text.len()).map(|start| text[start..].to_vec()));
}

#[test]
fn damaged() {
    for byte in [b'\n', b' ', b'#', b'=', b'/', b',', b'"', b'\\', b'[', b':', 0, 0xFF] {
        assert_nothing_leaks((0..CONFIG.len()).map(|index| {
            let mut damaged = CONFIG.as_bytes().to_vec();
            damaged[index] = byte;
            damaged
        }));
    }
}
