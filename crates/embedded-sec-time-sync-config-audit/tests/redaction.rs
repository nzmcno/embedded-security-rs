//! No output contains a part of a name, address, path, key or other value.

use embedded_sec_time_sync_config_audit::{audit, audit_keys, Findings, Policy, Program};
use std::collections::BTreeSet;

const CHRONY: &str = "server intranet-clock.example iburst key 987654321
pool provider-pool.example maxsources surprise-count
refclock SHM 0:perm=0666 refid CLOCKNAME
refclock SOCK /tmp/private-socket
ntstrustedcerts /tmp/company-root.pem
allow 203.0.113.0/99
allow visitors-segment.example
bindcmdaddress 203.0.113.77
cmdallow office-machine.example
user service-account
mailonchange someone@headquarters.example 0.5
include /srv/site-policy
authselectmode unknown-mode-word
unknown-setting unknown-value
987654321 SHA1 HEX:FEDCBA9876543210
";

const NTP: &str = "server intranet-clock.example key 987654321
server provider-pool.example unknown-word
crypto pw example-passphrase
keys /tmp/private-keys
trustedkey 11111111 (22222222 ... 33333333)
restrict 203.0.113.0 mask 255.0.255.0 unknown-flag-word
restrict office-machine.example
restrict default surprise-flag
includefile /srv/site-policy
nts ca /tmp/company-root.pem tlsciphersuites NULL-suite-name
tos minsane surprise-count
enable unknown-switch
";

const TIMESYNCD: &str = "[Time]
NTP=intranet-clock.example provider,pool,name \\
 office-machine.example
FallbackNTP=
RootDistanceMaxSec=surprise-count
UnknownSetting=unknown-value
[SecretSection]
";

const ARGUMENTS: &str = "-p
keyno:987654321:intranet-clock.example
-k/tmp/private-keys
-S
/tmp/program-of-owner
-Iuplink-segment0
unknown-argument
-Zunknown-value
";

const KEYS: &str = "987654321 MD5 HEX:FEDCBA9876543210
11111111 UnknownKind HEX:FEDCBA98765432100
7 SHA1 example-passphrase
22222222 example-passphrase
";

const VALUES: [&str; 38] = [
    "intranet-clock",
    "987654321",
    "provider-pool",
    "surprise-count",
    "CLOCKNAME",
    "private-socket",
    "company-root",
    "203.0.113",
    "visitors-segment",
    "office-machine",
    "service-account",
    "someone@headquarters",
    "site-policy",
    "unknown-mode-word",
    "unknown-setting",
    "unknown-value",
    "FEDCBA9876543210",
    "unknown-word",
    "example-passphrase",
    "private-keys",
    "11111111",
    "22222222",
    "33333333",
    "255.0.255.0",
    "unknown-flag-word",
    "surprise-flag",
    "NULL-suite-name",
    "unknown-switch",
    "provider,pool,name",
    "UnknownSetting",
    "SecretSection",
    "program-of-owner",
    "uplink-segment",
    "unknown-argument",
    "UnknownKind",
    ".example",
    "/srv/site",
    "/tmp/com",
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

/// Audits all texts and searches the output. Many give the same one, which is
/// searched once.
fn assert_nothing_leaks(program: Program, texts: impl Iterator<Item = Vec<u8>>) {
    let policy = Policy::new(program);
    let outputs: BTreeSet<String> = texts
        .flat_map(|text| {
            [
                output(&audit(&[text.as_slice()], &policy)),
                output(&audit_keys(&text, &policy)),
            ]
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

const TEXTS: [(Program, &str); 7] = [
    (Program::Chrony, CHRONY),
    (Program::Ntpd, NTP),
    (Program::Ntpsec, NTP),
    (Program::Timesyncd, TIMESYNCD),
    (Program::BusyboxNtpd, ARGUMENTS),
    (Program::Chrony, KEYS),
    (Program::Ntpd, KEYS),
];

#[test]
fn intact_and_truncated() {
    for (program, text) in TEXTS {
        let text = text.as_bytes();
        assert_nothing_leaks(program, (0..=text.len()).map(|end| text[..end].to_vec()));
        // Lines that begin in the middle of a value.
        assert_nothing_leaks(program, (0..text.len()).map(|start| text[start..].to_vec()));
    }
}

#[test]
fn damaged() {
    for (program, text) in TEXTS {
        for byte in [b'\n', b' ', b'#', b'=', b':', b'/', b'\\', 0, 0xFF] {
            assert_nothing_leaks(
                program,
                (0..text.len()).map(|index| {
                    let mut damaged = text.as_bytes().to_vec();
                    damaged[index] = byte;
                    damaged
                }),
            );
        }
    }
}

#[test]
fn text_of_another_program() {
    for (program, _) in TEXTS {
        assert_nothing_leaks(
            program,
            TEXTS.into_iter().map(|(_, text)| text.as_bytes().to_vec()),
        );
    }
}
