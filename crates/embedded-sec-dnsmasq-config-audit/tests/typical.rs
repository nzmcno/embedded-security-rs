//! The configuration of the example, and the steps that the README recommends.

mod common;

use common::{list, POLICY};
use embedded_sec_dnsmasq_config_audit::{audit, Severity};

/// As many tutorials have it.
const BEFORE: &str = "\
domain-needed
bogus-priv
server=192.0.2.53
dhcp-range=192.168.1.100,192.168.1.200,12h
dhcp-authoritative
local-service
listen-address=192.168.1.1
";

#[test]
fn before() {
    assert_eq!(
        list(&[BEFORE], &POLICY),
        [
            "low DMQ-LOCAL-SERVICE-OFF 0:6",
            "info DMQ-DHCP-AUTHORITATIVE 0:5",
            "medium DMQ-REBIND-OFF -",
            "info DMQ-DNSSEC-OFF -",
            "info DMQ-SERVER-ALL 0:3",
            "low DMQ-RESOLV-CONF -",
            "low DMQ-CLIENT-NAMES 0:4",
        ]
    );
}

#[test]
fn after() {
    let text = include_str!("../examples/dnsmasq.conf");
    let findings = list(&[text], &POLICY);
    assert_eq!(
        findings,
        [
            "info DMQ-DHCP-AUTHORITATIVE 0:9",
            "info DMQ-DNSSEC-OFF -",
            "info DMQ-SERVER-ALL 0:6",
        ]
    );
}

#[test]
fn an_empty_file_is_not_clean() {
    assert_eq!(
        list(&[""], &POLICY),
        [
            "low DMQ-FILE-EMPTY 0:1",
            "high DMQ-DNS-EVERYWHERE -",
            "medium DMQ-REBIND-OFF -",
            "info DMQ-DNSSEC-OFF -",
            "info DMQ-UPSTREAM-NOT-SEEN -",
            "info DMQ-QUERIES-LEAK -",
            "info DMQ-QUERIES-LEAK -",
        ]
    );
}

#[test]
fn a_full_list_keeps_the_highest_severity() {
    let findings = audit::<1>(&[b"".as_slice()], &POLICY);
    assert_eq!((findings.len(), findings.dropped()), (1, 6));
    assert_eq!(findings.highest_severity(), Some(Severity::High));
}
