//! Who gets an answer.

mod common;

use common::{check, run, LAN, OPEN, POLICY};
use embedded_sec_dnsmasq_config_audit::{FindingKind, Place, Policy, Version};

#[test]
fn interfaces() {
    check(
        OPEN,
        &POLICY,
        &[
            ("no-ping", &["high DMQ-DNS-EVERYWHERE -"]),
            ("interface=br-lan", &[]),
            ("interface=lo", &[]),
            ("interface=wan0", &["high DMQ-DNS-OUTSIDE 1:1"]),
            ("interface=wan*", &["high DMQ-DNS-OUTSIDE 1:1"]),
            ("interface=wan0:1", &["high DMQ-DNS-OUTSIDE 1:1"]),
            ("interface=\"wan0\" # x", &["high DMQ-DNS-OUTSIDE 1:1"]),
            ("interface=*", &["high DMQ-DNS-EVERYWHERE 1:1"]),
            ("interface=br-lan , eth5", &["medium DMQ-INTERFACE-UNKNOWN 1:1"]),
            ("interface=wan0\nexcept-interface=wan0", &[]),
            (
                "interface=wan0\ninterface=wan0",
                &["high DMQ-DNS-OUTSIDE 1:1", "high DMQ-DNS-OUTSIDE 1:2"],
            ),
            ("bind-interfaces\nbind-dynamic\ninterface=br-lan", &[]),
        ],
    );
}

#[test]
fn excluded_interfaces() {
    check(
        OPEN,
        &POLICY,
        &[
            ("except-interface=wan0", &["low DMQ-ALL-BUT-EXCLUDED 1:1"]),
            ("interface=*\nexcept-interface=w*", &["low DMQ-ALL-BUT-EXCLUDED 1:1"]),
            ("except-interface=eth9", &["high DMQ-DNS-OUTSIDE -"]),
            // A label, not the interface.
            ("except-interface=wan0:1", &["high DMQ-DNS-OUTSIDE -"]),
        ],
    );
    // Every line with a part of the outside counts, not only the first.
    let modems = Policy::new(&["ppp*"], &["br-lan"]).with_version(Version::new(2, 93));
    let expected: &[&str] = &["high DMQ-DNS-OUTSIDE 1:2"];
    let text = "interface=ppp0\ninterface=ppp1\nexcept-interface=ppp0";
    check(OPEN, &modems, &[(text, expected)]);

    let names: Vec<String> = (0..17).map(|number| format!("eth{number}")).collect();
    let text = format!("except-interface={}", names.join(","));
    let expected: &[&str] = &["high DMQ-TOO-MANY-NAMES 1:1", "high DMQ-DNS-OUTSIDE -"];
    check(OPEN, &POLICY, &[(text.as_str(), expected)]);
}

#[test]
fn addresses() {
    check(
        OPEN,
        &POLICY,
        &[
            ("listen-address=127.0.0.1,192.168.1.1", &[]),
            ("listen-address=127.0.0.1,198.51.100.7", &["high DMQ-DNS-OUTSIDE 1:1"]),
            ("listen-address=[::]", &["high DMQ-DNS-OUTSIDE 1:1"]),
            ("listen-address=fe80::1%wan0", &["high DMQ-DNS-OUTSIDE 1:1"]),
            ("listen-address=10.0.0.9", &["medium DMQ-INTERFACE-UNKNOWN 1:1"]),
            ("listen-address=router", &["medium DMQ-VALUE-MALFORMED 1:1"]),
            // No address at all.
            ("listen-address=,", &["high DMQ-DNS-EVERYWHERE -"]),
            // The manual and the changelog disagree, so this is no excuse.
            (
                "listen-address=198.51.100.7\nexcept-interface=wan0",
                &["high DMQ-DNS-OUTSIDE 1:1"],
            ),
        ],
    );
}

#[test]
fn local_service() {
    check(
        OPEN,
        &POLICY,
        &[
            ("local-service", &["info DMQ-DNS-LOCAL-SUBNETS 1:1"]),
            ("local-service=net", &["info DMQ-DNS-LOCAL-SUBNETS 1:1"]),
            ("local-service=host", &[]),
            (
                "local-service=all",
                &["medium DMQ-VALUE-MALFORMED 1:1", "high DMQ-DNS-EVERYWHERE -"],
            ),
            ("local-service\ninterface=br-lan", &["low DMQ-LOCAL-SERVICE-OFF 1:1"]),
            (
                "local-service\ninterface=wan0",
                &["low DMQ-LOCAL-SERVICE-OFF 1:1", "high DMQ-DNS-OUTSIDE 1:2"],
            ),
            // The empty option limits nothing, but it can switch `local-service` off.
            (
                "local-service\nexcept-interface=",
                &[
                    "medium DMQ-VALUE-MISSING 1:2",
                    "low DMQ-LOCAL-SERVICE-OFF 1:1",
                    "high DMQ-DNS-EVERYWHERE -",
                ],
            ),
        ],
    );
    let unknown = Policy::new(&["wan0"], &[]);
    let expected: &[&str] = &["info DMQ-OPTION-VERSION 1:1"];
    check(OPEN, &unknown, &[("local-service=host", expected)]);

    // No interface is named as outside. That does not matter for DNS on this
    // machine only, but it does for the subnets of all interfaces and for TFTP.
    check(
        OPEN,
        &Policy::new(&[], &["br-lan"]).with_version(Version::new(2, 93)),
        &[
            ("local-service=host", &[]),
            (
                "local-service",
                &["info DMQ-DNS-LOCAL-SUBNETS 1:1", "medium DMQ-INTERFACE-UNKNOWN -"],
            ),
            (
                "local-service=host\nenable-tftp\ntftp-secure\ntftp-root=/srv/tftp",
                &["medium DMQ-INTERFACE-UNKNOWN -", "low DMQ-TFTP-CONTENT 1:2"],
            ),
        ],
    );

    let findings = run(&[OPEN, "local-service\ninterface=br-lan"], &POLICY);
    let related = findings
        .iter()
        .find(|finding| finding.kind == FindingKind::LocalServiceOff)
        .and_then(|finding| finding.related);
    assert_eq!(related, Some(Place { file: 1, line: 2 }));
}

#[test]
fn authoritative_server() {
    check(
        OPEN,
        &POLICY,
        &[
            (
                "auth-server=ns.example,wan0",
                &["low DMQ-ALL-BUT-EXCLUDED 1:1", "info DMQ-AUTH-SERVER 1:1"],
            ),
            // IPv6 is still answered as a resolver.
            (
                "auth-server=ns.example,wan0/4",
                &["high DMQ-DNS-EVERYWHERE -", "info DMQ-AUTH-SERVER 1:1"],
            ),
            (
                "interface=br-lan\nauth-server=ns.example,wan0/5",
                &["medium DMQ-VALUE-MALFORMED 1:2", "info DMQ-AUTH-SERVER 1:2"],
            ),
            (
                "interface=br-lan\nauth-server=ns.example,wan0\nauth-sec-servers=ns2.example",
                &["info DMQ-AUTH-SERVER 1:2", "low DMQ-ZONE-TRANSFER 1:3"],
            ),
            (
                "interface=br-lan\nauth-server=ns.example,wan0\nauth-sec-servers=ns2.example\n\
                 auth-peer=192.0.2.9",
                &["info DMQ-AUTH-SERVER 1:2"],
            ),
        ],
    );
}

#[test]
fn what_the_caller_knows() {
    check(
        OPEN,
        &POLICY.with_firewall(),
        &[
            ("no-ping", &["low DMQ-DNS-EVERYWHERE -"]),
            ("interface=wan0", &["low DMQ-DNS-OUTSIDE 1:1"]),
        ],
    );
    check(
        OPEN,
        &Policy::new(&[], &["br-lan"]),
        &[(
            "no-ping",
            &["medium DMQ-INTERFACE-UNKNOWN -", "high DMQ-DNS-EVERYWHERE -"],
        )],
    );
}

#[test]
fn dns_switched_off() {
    check(
        OPEN,
        &POLICY,
        &[
            ("port=0\ninterface=wan0", &["info DMQ-DNS-OFF 1:1"]),
            ("port=0", &["info DMQ-DNS-OFF 1:1"]),
            // Which one counts is not documented.
            (
                "port=0\nport=53\ninterface=wan0",
                &["medium DMQ-OPTION-REPEATED 1:2", "high DMQ-DNS-OUTSIDE 1:3"],
            ),
        ],
    );
}

#[test]
fn dhcp_and_router_advertisements() {
    check(
        LAN,
        &POLICY,
        &[
            ("dhcp-ignore-names\ndhcp-range=192.168.1.100,192.168.1.200,12h", &[]),
            ("dhcp-ignore-names\ndhcp-range=192.168.1.0,static\ndhcp-authoritative", &[
                "info DMQ-DHCP-AUTHORITATIVE 1:3",
            ]),
            (
                "dhcp-ignore-names\ndhcp-range=nonsense",
                &["medium DMQ-VALUE-MALFORMED 1:2"],
            ),
            (
                "dhcp-ignore-names\ndhcp-range=192.168.1.100,192.168.1.200\nenable-ra",
                &["low DMQ-NO-EFFECT 1:3"],
            ),
            (
                "dhcp-ignore-names\ndhcp-range=192.168.1.100,192.168.1.200\n\
                 bridge-interface=br-lan,wan0",
                &["medium DMQ-DHCP-OUTSIDE 1:2"],
            ),
        ],
    );
    // Everything here is also open for DNS.
    let dns = "high DMQ-DNS-OUTSIDE 1:1";
    check(
        OPEN,
        &POLICY,
        &[
            (
                "interface=wan0\ndhcp-ignore-names\ndhcp-range=192.168.1.100,192.168.1.200",
                &[dns, "medium DMQ-DHCP-OUTSIDE 1:3"],
            ),
            (
                "interface=wan0\ndhcp-ignore-names\ndhcp-range=192.168.1.100,192.168.1.200\n\
                 dhcp-authoritative",
                &[dns, "medium DMQ-DHCP-OUTSIDE 1:3", "medium DMQ-DHCP-AUTHORITATIVE 1:4"],
            ),
            (
                "interface=wan0\ndhcp-ignore-names\ndhcp-range=192.168.1.100,192.168.1.200\n\
                 no-dhcpv6-interface=wan0",
                &[dns, "medium DMQ-DHCP-OUTSIDE 1:3"],
            ),
            (
                "interface=wan0\ndhcp-ignore-names\ndhcp-range=192.168.1.100,192.168.1.200\n\
                 no-dhcp-interface=wan0",
                &[dns],
            ),
            (
                "interface=wan0\ndhcp-ignore-names\ndhcp-range=::1,constructor:br-lan,slaac",
                &[dns, "medium DMQ-DHCP-OUTSIDE 1:3", "medium DMQ-RA-OUTSIDE 1:3"],
            ),
            (
                "interface=wan0\ndhcp-ignore-names\ndhcp-range=fd00::,ra-only",
                &[dns, "medium DMQ-RA-OUTSIDE 1:3"],
            ),
            (
                "interface=wan0\ndhcp-ignore-names\ndhcp-range=fd00::10,fd00::20\nenable-ra",
                &[dns, "medium DMQ-DHCP-OUTSIDE 1:3", "medium DMQ-RA-OUTSIDE 1:4"],
            ),
            (
                "interface=wan0\ndhcp-ignore-names\ndhcp-range=fd00::,ra-only\n\
                 no-dhcpv6-interface=wan0",
                &[dns],
            ),
            (
                "listen-address=198.51.100.7\ndhcp-ignore-names\n\
                 dhcp-range=192.168.1.100,192.168.1.200",
                &[dns, "medium DMQ-DHCP-OUTSIDE 1:3"],
            ),
        ],
    );
}
