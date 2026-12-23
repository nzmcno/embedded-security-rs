//! No output contains a part of a name, address, path or other value.

use embedded_sec_miniupnpd_config_audit::{audit, Findings, Firewall, Network, Setup, Version};
use std::collections::BTreeSet;

const CONFIG: &str = "ext_ifname=private-uplink
listening_ip=private-uplink 192.168.123.45/99
ext_ip=203.0.113.77
ext_perform_stun=surprise-value
ext_perform_stun=yes
ext_stun_host=stunserver.customer.example
secure_mode=strange-choice
lease_file=/tmp/customer-files
lease_file=relative/customer-files
presentation_url=http://operator-name:hunter2hunter2@router.customer.example/
uuid=deadbeef-0123-4567-89ab-somebodys-id
serial=SERIAL-NUMBER-777
friendly_name=Router of somebody
log_level=unheard-of-level
https_port=9876543210
unknown-setting=unknown-value
broken-line-in-between
allow 24680-24689 192.168.123.0/24 13579-13580
allow 80 192.168.123.045 8080 \"description-of-program\"
deny 24680 198.51.100.0 0-65535
deny nobody-comes-in-here
";

const VALUES: [&str; 27] = [
    "private-uplink",
    "192.168.123.45/99",
    "203.0.113.77",
    "surprise-value",
    "stunserver.customer.example",
    "strange-choice",
    "/tmp/customer-files",
    "relative/customer-files",
    "operator-name:hunter2hunter2",
    "router.customer.example",
    "deadbeef-0123-4567-89ab-somebodys-id",
    "SERIAL-NUMBER-777",
    "Router of somebody",
    "unheard-of-level",
    "9876543210",
    "unknown-setting",
    "unknown-value",
    "broken-line-in-between",
    "24680-24689",
    "192.168.123.0/24",
    "13579-13580",
    "192.168.123.045",
    "description-of-program",
    "198.51.100.0",
    "nobody-comes-in-here",
    "10.77.88.0",
    "172.31.99.0",
];

/// Every run of 8 characters of the values.
fn forbidden() -> Vec<&'static str> {
    // All values are ASCII.
    VALUES
        .into_iter()
        .flat_map(|value| (8..=value.len()).map(move |end| &value[end - 8..end]))
        .collect()
}

fn output(findings: &Findings<96>, setup: &Setup<'_>) -> String {
    let mut output = format!("{findings:?}\n{setup:?}\n");
    for finding in findings.iter() {
        output += &format!("{finding}\n{finding:?}\n{}\n", finding.kind.code());
    }
    output
}

/// Audits all texts and searches the output. Many give the same one, which is
/// searched once.
fn assert_nothing_leaks(texts: impl Iterator<Item = Vec<u8>>) {
    let home: Vec<Network> = [([10, 77, 88, 0], 24), ([172, 31, 99, 0], 24)]
        .into_iter()
        .filter_map(|(address, prefix)| Network::new(address, prefix))
        .collect();
    assert_eq!(home.len(), 2);
    let setups = [
        Setup::unknown(),
        Setup::unknown()
            .with_version(Version::new(2, 3, 14))
            .with_firewall(Firewall::Netfilter)
            .with_home_networks(&home),
    ];
    let mut outputs = BTreeSet::new();
    for text in texts {
        for setup in &setups {
            outputs.insert(output(&audit(&text, setup), setup));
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
    for byte in [b'\n', b' ', b'=', b'/', b'.', b'0', 0, 0xFF] {
        assert_nothing_leaks((0..CONFIG.len()).map(|index| {
            let mut damaged = CONFIG.as_bytes().to_vec();
            damaged[index] = byte;
            damaged
        }));
    }
}
