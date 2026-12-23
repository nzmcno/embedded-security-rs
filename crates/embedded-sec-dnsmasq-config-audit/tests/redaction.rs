//! No output contains a part of a name, address, path or other value.

use embedded_sec_dnsmasq_config_audit::{audit, Findings, Policy};
use std::collections::BTreeSet;

const CONFIG: &str = "interface=private-lan0,private-lan1
except-interface=guest-segment0
listen-address=203.0.113.77,printer-room
auth-server=ns.headquarters.example,uplink-segment/9
server=/intranet.example/203.0.113.88#5353
server=resolver.provider.example
address=/secret-machine.example/203.0.113.99
rebind-domain-ok=/partner-company.example/
trust-anchor=zone-of-partner.example,12345,8,2,FEDCBA9876543210
dnssec
dhcp-range=tag:visitors-only,nonsense-range
dhcp-host=11:22:33:44:55:66,laptop-of-someone
dhcp-option=option:router,203.0.113.66
enable-tftp=boot-segment
tftp-root=/srv/firmware-images,lab-segment
dhcp-script=/tmp/lease-program
conf-script=/usr/sbin/make-config secret-argument
conf-dir=/srv/more-snippets
user=service-account
user=other-account
unknown-option=unknown-value
no-ping=surprise-value
txt-record=\"open quoted-text
";

const VALUES: [&str; 32] = [
    "private-lan",
    "guest-segment",
    "203.0.113",
    "printer-room",
    "headquarters",
    "uplink-segment",
    "intranet.example",
    "resolver.provider",
    "secret-machine",
    "partner-company",
    "zone-of-partner",
    "FEDCBA9876543210",
    "visitors-only",
    "nonsense-range",
    "11:22:33:44:55:66",
    "laptop-of-someone",
    "boot-segment",
    "/srv/firmware-images",
    "lab-segment",
    "/tmp/lease-program",
    "/usr/sbin/make-config",
    "secret-argument",
    "/srv/more-snippets",
    "service-account",
    "other-account",
    "unknown-option",
    "unknown-value",
    "surprise-value",
    "quoted-text",
    "policy-outside",
    "policy-inside",
    "198.51.100.55",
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

/// Audits all texts and searches the output. Many give the same one, which is
/// searched once.
fn assert_nothing_leaks(texts: impl Iterator<Item = Vec<u8>>) {
    let policy = Policy::new(&["policy-outside0", "198.51.100.55"], &["policy-inside0"]);
    let outputs: BTreeSet<String> = texts
        .map(|text| output(&audit(&[text.as_slice()], &policy), &policy))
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
    // Lines that begin in the middle of a value.
    assert_nothing_leaks((0..text.len()).map(|start| text[start..].to_vec()));
}

#[test]
fn damaged() {
    for byte in [b'\n', b' ', b'#', b'=', b'/', b',', b'"', b'\\', 0, 0xFF] {
        assert_nothing_leaks((0..CONFIG.len()).map(|index| {
            let mut damaged = CONFIG.as_bytes().to_vec();
            damaged[index] = byte;
            damaged
        }));
    }
}
