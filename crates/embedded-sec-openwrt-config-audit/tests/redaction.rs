//! No text of a configuration reaches an output.

mod common;

use common::run_with;
use embedded_sec_openwrt_config_audit::{audit, ConfigFile, Policy};

/// Every sensitive text in the fixtures has one of these.
const MARKS: [&str; 3] = ["zebra", "192.0.2.", "02:00:00"];

const FIXTURES: [(ConfigFile, &str); 6] = [
    (
        ConfigFile::Wireless,
        "config wifi-iface 'zebra0'\noption ssid 'zebranet'\noption encryption 'zebra+psk'\n\
         option key 'zebranet'\noption ieee80211w zebra\noption mode zebra\n\
         option disabled zebra\noption Key zebra\noption zebra zebra\n",
    ),
    (
        ConfigFile::Firewall,
        "config zone\noption name zebra\nlist network wan\noption input ACCEPT\n\
         option zebra 1\nconfig zone\noption name zebra\n\
         config rule\noption name zebra\noption src zebra\noption src_ip 192.0.2.7\n\
         option src_mac 02:00:00:00:00:01\noption target ACCEPT\noption family zebra\n\
         config redirect\noption src zebra\noption dest_ip 192.0.2.8\n\
         config include\noption path /zebra\nconfig zebra\n",
    ),
    (
        ConfigFile::Dropbear,
        "config dropbear\noption Interface zebra\noption Port zebra\noption RootLogin zebra\n",
    ),
    (
        ConfigFile::Uhttpd,
        "config uhttpd zebra\nlist listen_http 192.0.2.1:zebra\noption ubus_prefix /zebra\n",
    ),
    (
        ConfigFile::Dhcp,
        "config dnsmasq\noption localservice zebra\nconfig dhcp zebra\noption interface zebra\n",
    ),
    (
        ConfigFile::Rpcd,
        "config login\noption username zebra\noption password zebra\nlist write '*'\n",
    ),
];

fn check(file: ConfigFile, text: &str) {
    let policy = Policy::new().with_outside_networks(&["zebra"]);
    let findings = run_with(file, text, &policy);
    assert!(!findings.is_empty(), "{text}");
    let mut output = format!("{findings:?} {policy:?}");
    for finding in findings.iter() {
        output += &format!(" {finding} {finding:?}");
    }
    let output = output.to_lowercase();
    for mark in MARKS {
        assert!(!output.contains(mark), "{output}");
    }
}

#[test]
fn intact_files() {
    for (file, text) in FIXTURES {
        check(file, text);
    }
}

#[test]
fn damaged_files() {
    for (file, text) in FIXTURES {
        // Values end up where keywords, names and kinds are expected.
        for (from, to) in [
            ("option ", ""),
            ("option ", "option\n"),
            (" ", "\n"),
            ("\n", " "),
            ("\n", "'\n"),
            ("\n", ";"),
            ("config ", "package "),
            ("option ", "list "),
        ] {
            let damaged = text.replace(from, to);
            let findings = audit::<16, 64>(file, Some(damaged.as_bytes()), &Policy::new());
            let output = format!("{findings:?}").to_lowercase();
            for mark in MARKS {
                assert!(!output.contains(mark), "{from:?} {to:?} {output}");
            }
        }
    }
}
