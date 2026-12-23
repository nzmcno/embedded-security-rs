//! Rebinding, DNSSEC, upstream servers and fixed answers.

mod common;

use common::{check, list, run, LAN, NO_SERVER, POLICY};
use embedded_sec_dnsmasq_config_audit::{FindingKind, Policy, Version};

/// 64 digits, not a digest of a real key.
const DIGEST: &str = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";

#[test]
fn defaults() {
    assert_eq!(
        list(&["interface=br-lan"], &POLICY),
        [
            "medium DMQ-REBIND-OFF -",
            "info DMQ-DNSSEC-OFF -",
            "info DMQ-UPSTREAM-NOT-SEEN -",
            "info DMQ-QUERIES-LEAK -",
            "info DMQ-QUERIES-LEAK -",
        ]
    );
}

#[test]
fn rebinding() {
    check(
        LAN,
        &POLICY,
        &[
            ("rebind-localhost-ok", &["low DMQ-REBIND-LOCALHOST 1:1"]),
            ("rebind-domain-ok=corp.example", &["info DMQ-REBIND-DOMAIN 1:1"]),
            ("rebind-domain-ok=/corp.example/lan/", &["info DMQ-REBIND-DOMAIN 1:1"]),
            ("rebind-domain-ok=/corp.example/com/", &["medium DMQ-REBIND-DOMAIN 1:1"]),
        ],
    );
}

#[test]
fn dnssec() {
    let new = format!("trust-anchor=.,38696,8,2,{DIGEST}");
    let old = format!("trust-anchor=.,20326,8,2,{DIGEST}");
    let class = format!("trust-anchor=.,IN,38696,8,2,{DIGEST}");
    let short = format!("trust-anchor=.,38696,8,2,{}", &DIGEST[1..]);
    let foreign = format!("trust-anchor=.,12345,8,2,{DIGEST}");
    let island = format!("trust-anchor=a.example,12345,8,2,{DIGEST}");
    let text = |anchors: &[&str]| format!("dnssec\n{}", anchors.join("\n"));
    let cases: [(String, &[&str]); 14] = [
        // Not a key of IANA. The good one next to it does not make it harmless.
        (text(&[&new, &foreign]), &["medium DMQ-VALUE-MALFORMED 1:3"]),
        // Nothing for the root.
        (text(&[&island]), &["medium DMQ-ANCHOR-MISSING 1:1"]),
        (text(&[&new, &island]), &[]),
        (text(&[&new]), &[]),
        (text(&[&class]), &[]),
        (text(&[&old, &new]), &[]),
        (text(&[&old]), &["medium DMQ-ANCHOR-OLD 1:2"]),
        (text(&[]), &["medium DMQ-ANCHOR-MISSING 1:1"]),
        (
            text(&[&short]),
            &["medium DMQ-VALUE-MALFORMED 1:2", "medium DMQ-ANCHOR-MISSING 1:1"],
        ),
        (text(&[&new, "trust-anchor=a.example"]), &["low DMQ-ANCHOR-NEGATIVE 1:3"]),
        (text(&[&new, "trust-anchor=."]), &["medium DMQ-ANCHOR-NEGATIVE 1:3"]),
        (text(&[&new, "dnssec-check-unsigned"]), &[]),
        (
            text(&[&new, "dnssec-check-unsigned=no"]),
            &["medium DMQ-DNSSEC-UNSIGNED 1:3"],
        ),
        (
            text(&[
                &new,
                "dnssec-no-timecheck",
                "dnssec-debug",
                "proxy-dnssec",
                "cache-size=100",
            ]),
            &[
                "low DMQ-DNSSEC-PROXY 1:5",
                "low DMQ-DNSSEC-NO-TIME 1:3",
                "medium DMQ-DNSSEC-DEBUG 1:4",
                "medium DMQ-DNSSEC-CACHE 1:6",
            ],
        ),
    ];
    for (text, expected) in &cases {
        check(LAN, &POLICY, &[(text.as_str(), *expected)]);
    }
    check(LAN, &POLICY, &[("proxy-dnssec", &["medium DMQ-DNSSEC-PROXY 1:1"])]);
}

#[test]
fn the_default_for_unsigned_answers_depends_on_the_version() {
    let text = format!("dnssec\ntrust-anchor=.,38696,8,2,{DIGEST}");
    let unsigned: &[&str] = &["medium DMQ-DNSSEC-UNSIGNED -"];
    let unknown = Policy::new(&["wan0"], &["br-lan"]);
    check(LAN, &unknown, &[(text.as_str(), unsigned)]);
    let before = unknown.with_version(Version::new(2, 79));
    check(LAN, &before, &[(text.as_str(), unsigned)]);
    let since = unknown.with_version(Version::new(2, 80));
    check(LAN, &since, &[(text.as_str(), &[])]);
}

#[test]
fn servers() {
    let none = "info DMQ-NO-UPSTREAM -";
    check(
        NO_SERVER,
        &POLICY,
        &[
            ("no-ping", &[none]),
            ("server=192.0.2.1#53", &["info DMQ-SERVER-ALL 1:1"]),
            ("server=192.0.2.1@wan0", &["info DMQ-SERVER-ALL 1:1"]),
            ("server=/com/192.0.2.1", &["info DMQ-SERVER-ALL 1:1"]),
            ("server=/#/192.0.2.1", &["info DMQ-SERVER-ALL 1:1"]),
            (
                "server=192.0.2.1@192.0.2.9#4000",
                &["medium DMQ-QUERY-PORT 1:1", "info DMQ-SERVER-ALL 1:1"],
            ),
            (
                "server=dns.example",
                &["low DMQ-SERVER-BY-NAME 1:1", "info DMQ-SERVER-ALL 1:1"],
            ),
            (
                "server=/a.example/b.example/192.0.2.1",
                &["info DMQ-SERVER-NAMES 1:1", none],
            ),
            ("rev-server=192.168.0.0/16,192.0.2.1", &["info DMQ-SERVER-NAMES 1:1", none]),
            // Answered here only, or by the usual servers.
            ("local=/lan/", &[none]),
            ("server=/a.example/#", &[none]),
            ("local=/com/", &["medium DMQ-ANSWER-ALL 1:1", none]),
            ("server=/a.example", &["medium DMQ-VALUE-MALFORMED 1:1", none]),
        ],
    );
    let resolv_conf = list(&["server=192.0.2.1\ninterface=br-lan"], &POLICY);
    assert!(resolv_conf.contains(&String::from("low DMQ-RESOLV-CONF -")));
    let file = list(&["resolv-file=/a\ninterface=br-lan"], &POLICY);
    assert!(file.contains(&String::from("info DMQ-UPSTREAM-NOT-SEEN 0:1")));
}

#[test]
fn fixed_answers() {
    check(
        LAN,
        &POLICY,
        &[
            ("address=/a.example/192.0.2.1", &["info DMQ-ANSWER-NAMES 1:1"]),
            ("host-record=a.example,192.0.2.1", &["info DMQ-ANSWER-NAMES 1:1"]),
            ("cname=a.example,b.example", &["info DMQ-ANSWER-NAMES 1:1"]),
            ("address=/a.example/0.0.0.0", &["info DMQ-NAMES-BLOCKED 1:1"]),
            ("address=/a.example/::", &["info DMQ-NAMES-BLOCKED 1:1"]),
            ("address=/a.example/#", &["info DMQ-NAMES-BLOCKED 1:1"]),
            (
                "no-ping\naddress=/a.example/\naddress=/b.example/127.0.0.1",
                &["info DMQ-NAMES-BLOCKED 1:2"],
            ),
            ("address=/#/192.0.2.1", &["medium DMQ-ANSWER-ALL 1:1"]),
            ("address=/*.de/192.0.2.1", &["medium DMQ-ANSWER-ALL 1:1"]),
            ("address=/a.example/b.example", &["medium DMQ-VALUE-MALFORMED 1:1"]),
            ("address=192.0.2.1", &["medium DMQ-VALUE-MALFORMED 1:1"]),
        ],
    );
}

#[test]
fn many_lines_give_one_finding() {
    let text = "address=/a.example/\n".repeat(1000);
    let findings = run(&[LAN, &text], &POLICY);
    let blocked = findings
        .iter()
        .find(|finding| finding.kind == FindingKind::NamesBlocked);
    assert_eq!(blocked.map(|finding| finding.count), Some(1000));
}

#[test]
fn how_queries_are_sent() {
    check(
        LAN,
        &POLICY,
        &[
            ("query-port=0", &["medium DMQ-QUERY-PORT 1:1"]),
            ("all-servers", &["info DMQ-ALL-SERVERS 1:1"]),
            ("strict-order", &["info DMQ-STRICT-ORDER 1:1"]),
            (
                "strict-order\nall-servers",
                &["info DMQ-ALL-SERVERS 1:2", "low DMQ-STRICT-ORDER 1:1"],
            ),
            ("add-mac", &["low DMQ-CLIENT-IDENTITY 1:1"]),
            ("add-cpe-id=a", &["low DMQ-CLIENT-IDENTITY 1:1"]),
            ("umbrella", &["low DMQ-CLIENT-IDENTITY 1:1"]),
            ("add-subnet=32,128", &["low DMQ-CLIENT-IDENTITY 1:1"]),
            ("add-subnet=192.0.2.0/24", &["low DMQ-CLIENT-IDENTITY 1:1"]),
            ("add-subnet=0,0", &[]),
            ("add-subnet", &[]),
            ("enable-dbus", &["low DMQ-RUNTIME-CONTROL 1:1"]),
            ("enable-ubus", &["low DMQ-RUNTIME-CONTROL 1:1"]),
        ],
    );
}
