//! What the rules let in.

mod common;

use common::{filter, input, run, short, v4, QUIET_V4, QUIET_V6};
use embedded_sec_firewall_ruleset_audit::{Chain, FindingKind, ManagedPort, Settings, Transport};

#[test]
fn quiet_rulesets_have_no_findings() {
    assert!(v4(QUIET_V4).is_empty());
    assert!(input("").is_empty());
    // Only replies, only private or few senders, only loopback, only drops.
    for rule in [
        "-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT",
        "-A INPUT -s 192.168.0.0/16 -p tcp -m tcp --dport 22 -j ACCEPT",
        "-A INPUT -s 10.0.0.0/8 -j ACCEPT",
        "-A INPUT -i lo -p tcp -m tcp --dport 22 -j ACCEPT",
        "-A INPUT -p tcp -m tcp ! --syn -j ACCEPT",
        "-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT",
        "-A INPUT -j LOG --log-prefix \"-j ACCEPT \"",
        "-A INPUT -p tcp -j REJECT --reject-with tcp-reset",
    ] {
        assert!(input(rule).is_empty(), "{rule}");
    }
}

#[test]
fn policies() {
    assert_eq!(v4(&filter("ACCEPT", "DROP", "")), ["high POLICY-OPEN 2"]);
    assert_eq!(v4(&filter("DROP", "ACCEPT", "")), ["high POLICY-OPEN 3"]);
    assert_eq!(
        v4(&filter("ACCEPT", "DROP", "-A INPUT -j DROP")),
        ["info POLICY-FALLBACK 2"]
    );
    assert_eq!(
        v4(&filter("ACCEPT", "DROP", "-A INPUT -j RETURN\n-A INPUT -j DROP")),
        ["high POLICY-OPEN 2", "low RULE-UNREACHED 7"]
    );
}

#[test]
fn rules_that_accept_everything() {
    // Different ways to write the same.
    for rule in [
        "-A INPUT -j ACCEPT",
        "-A INPUT -s 0.0.0.0/0 -j ACCEPT",
        "-A INPUT -i + -j ACCEPT",
        "-A INPUT -m comment --comment \"only the \\\"lan\\\"\" -j ACCEPT",
        "-A INPUT -m conntrack --ctstate NEW,RELATED,ESTABLISHED -j ACCEPT",
        "-A INPUT -m state ! --state INVALID -j ACCEPT",
        "-A INPUT ! -s 192.168.0.0/16 -j ACCEPT",
        "[12:720] -A INPUT -j ACCEPT",
        "--append INPUT --jump ACCEPT",
    ] {
        assert_eq!(input(rule), ["high ACCEPT-ALL 6"], "{rule}");
    }
    // In parts.
    assert_eq!(
        input("-A INPUT -s 0.0.0.0/1 -j ACCEPT\n-A INPUT -s 128.0.0.0/1 -j ACCEPT"),
        ["high ACCEPT-ALL 6"]
    );
    assert_eq!(
        input("-A INPUT -p tcp -j ACCEPT\n-A INPUT -p udp -j ACCEPT"),
        ["high ACCEPT-ALL 6"]
    );
    assert_eq!(
        input("-A INPUT -j sub\n-A sub -j ACCEPT"),
        ["high ACCEPT-ALL 7"]
    );
}

#[test]
fn interfaces() {
    let text = filter("DROP", "DROP", "-A INPUT -i eth0 -j ACCEPT");
    assert_eq!(v4(&text), ["low ACCEPT-INTERFACE 6"]);
    let with = |outside: &[&str]| {
        let settings = Settings::new().with_outside_interfaces(outside);
        short(&run(&text, Some(QUIET_V6), &settings))
    };
    assert_eq!(with(&["eth0"]), ["high ACCEPT-ALL 6"]);
    assert_eq!(with(&["eth0", "eth1"]), ["low OUTSIDE-NOT-NAMED 0", "high ACCEPT-ALL 6"]);
    assert_eq!(with(&["wan"]), ["low OUTSIDE-NOT-NAMED 0"]);

    // Everything but the inner network: that includes the outside.
    assert_eq!(
        input("-A INPUT ! -i br0 -j ACCEPT"),
        ["medium ACCEPT-INTERFACE 6"]
    );
    assert_eq!(
        input("-A INPUT -i eth0 -j DROP\n-A INPUT -j ACCEPT"),
        ["medium ACCEPT-INTERFACE 7"]
    );
}

#[test]
fn ports() {
    let ssh = FindingKind::PortOpen(Chain::Input, ManagedPort::tcp(22));
    for rule in [
        "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT",
        "-A INPUT -p 6 --destination-port 22:22 -j ACCEPT",
        "-A INPUT -p tcp -m multiport --dports 22,443 -j ACCEPT",
        "-A INPUT -d 192.0.2.1/32 -p tcp -m tcp --dport 22 -j ACCEPT",
        "-A INPUT -p tcp -m conntrack --ctstate NEW -m tcp --dport 22 -j ACCEPT",
        "-A INPUT -p tcp -m tcp --dport 22 --tcp-flags FIN,SYN,RST,ACK SYN -j ACCEPT",
        "-A INPUT -p tcp -m tcp --sport 1024:65535 --dport 22 -j ACCEPT",
    ] {
        let text = filter("DROP", "DROP", rule);
        let findings = run(&text, Some(QUIET_V6), &Settings::new());
        assert_eq!(findings.contains(ssh), Some(true), "{rule}");
        assert_eq!(short(&findings), ["high PORT-OPEN 6"], "{rule}");
    }
    // 8 of the 28 sample addresses.
    assert_eq!(
        input("-A INPUT -s 128.0.0.0/2 -p tcp -m tcp --dport 22 -j ACCEPT"),
        ["medium PORT-OPEN 6"]
    );
    assert_eq!(
        input("-A INPUT -i eth0 -p tcp -m tcp --dport 22 -j ACCEPT"),
        ["low PORT-OPEN 6"]
    );
    // FTP, SSH, Telnet and HTTP.
    assert_eq!(
        input("-A INPUT -p tcp -m multiport --dports 20:25,80 -j ACCEPT"),
        ["high PORT-OPEN 6"; 4]
    );
    // UDP 22 is not SSH.
    assert!(input("-A INPUT -p udp -m udp --dport 22 -j ACCEPT").is_empty());
}

#[test]
fn an_earlier_rule_protects_a_port() {
    assert_eq!(
        input(
            "-A INPUT ! -s 192.168.0.0/16 -p tcp -m tcp --dport 22 -j DROP\n\
             -A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"
        ),
        [""; 0]
    );
}

#[test]
fn other_ports() {
    let ports = [ManagedPort::udp(5683)];
    let settings = Settings::new().with_ports(&ports);
    let text = filter(
        "DROP",
        "DROP",
        "-A INPUT -p udp -m udp --dport 5683 -j ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT",
    );
    let findings = run(&text, Some(QUIET_V6), &settings);
    assert_eq!(short(&findings), ["high PORT-OPEN 6"]);
}

#[test]
fn a_wide_rule_does_not_hide_a_wider_one() {
    // Everything on the inner interface, and all of TCP everywhere.
    assert_eq!(
        input("-A INPUT -i br0 -j ACCEPT\n-A INPUT -p tcp -j ACCEPT"),
        ["low ACCEPT-INTERFACE 6", "high PORT-RANGE 7"]
    );
    // The place is the rule for the other interface.
    assert_eq!(
        input("-A INPUT -i br0 -j ACCEPT\n-A INPUT -i eth0 -p tcp --dport 22 -j ACCEPT"),
        ["low ACCEPT-INTERFACE 6", "low PORT-OPEN 7"]
    );
    // Everything for some addresses, and SSH for all.
    assert_eq!(
        input("-A INPUT -s 128.0.0.0/2 -j ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT"),
        ["medium ACCEPT-ALL 6", "high PORT-OPEN 7"]
    );
    assert_eq!(
        v4(&filter("ACCEPT", "DROP", "-A INPUT -i br0 -j ACCEPT\n-A INPUT -j DROP")),
        ["low ACCEPT-INTERFACE 6", "info POLICY-FALLBACK 2"]
    );
}

#[test]
fn an_opening_for_some_does_not_hide_a_doubt() {
    let narrow = "-A INPUT -s 128.0.0.0/2 -p tcp --dport 22 -j ACCEPT";
    let unknown = "-m set --match-set x src -j ACCEPT";
    assert_eq!(
        input(&format!("{narrow}\n-A INPUT -p tcp --dport 22 {unknown}")),
        ["medium PORT-OPEN 6", "medium PORT-UNCLEAR 7", "low RULE-UNCLEAR 7"]
    );
    assert_eq!(
        input(&format!("-A INPUT -s 128.0.0.0/2 -j ACCEPT\n-A INPUT {unknown}")),
        ["medium ACCEPT-ALL 6", "medium CHAIN-UNCLEAR 7", "low RULE-UNCLEAR 7"]
    );
    // Open to most already: the doubt about the rest changes nothing.
    assert_eq!(
        input(&format!("-A INPUT ! -s 5.0.0.0/8 -j ACCEPT\n-A INPUT {unknown}")),
        ["high ACCEPT-ALL 6", "low RULE-UNCLEAR 7"]
    );
}

#[test]
fn port_ranges() {
    let range = FindingKind::PortRange(Chain::Input, Transport::Tcp);
    for rule in [
        "-A INPUT -p tcp -j ACCEPT",
        "-A INPUT -p tcp -m tcp --dport 1:65535 -j ACCEPT",
        "-A INPUT -p tcp -m tcp --dport 0:65535 -j ACCEPT",
        "-A INPUT -p tcp -m multiport --dports 1:32767,32768:65535 -j ACCEPT",
    ] {
        let text = filter("DROP", "DROP", rule);
        let findings = run(&text, Some(QUIET_V6), &Settings::new());
        assert_eq!(findings.contains(range), Some(true), "{rule}");
        assert_eq!(short(&findings), ["high PORT-RANGE 6"], "{rule}");
    }
    let text = filter("DROP", "DROP", "-A INPUT -p tcp -m tcp --dport 1024:65535 -j ACCEPT");
    let findings = run(&text, Some(QUIET_V6), &Settings::new());
    assert_eq!(short(&findings)[0], "medium PORT-RANGE 6");
    let is_open = |port| findings.contains(FindingKind::PortOpen(Chain::Input, port));
    assert_eq!(is_open(ManagedPort::tcp(1883)), Some(true));
    assert_eq!(is_open(ManagedPort::tcp(22)), Some(false));
}

#[test]
fn unknown_conditions_are_not_guessed() {
    assert_eq!(
        input("-A INPUT -p tcp -m tcp --dport 22 -m limit --limit 3/min -j ACCEPT"),
        ["medium PORT-UNCLEAR 6", "low RULE-UNCLEAR 6"]
    );
    for condition in [
        "-m mark --mark 0x1",
        "-m set --match-set trusted src",
        "-m set ! --match-set banned src",
        "-m time --timestart 08:00",
        "-m unheard-of",
        "-s host.example",
    ] {
        assert_eq!(
            input(&format!("-A INPUT {condition} -j ACCEPT")),
            ["medium CHAIN-UNCLEAR 6", "low RULE-UNCLEAR 6"],
            "{condition}"
        );
        // The same condition in front of a drop does not close a chain.
        assert_eq!(
            input(&format!("-A INPUT {condition} -j DROP\n-A INPUT -j ACCEPT")),
            ["medium CHAIN-UNCLEAR 6", "low RULE-UNCLEAR 6"],
            "{condition}"
        );
        // Without influence on the result it is only mentioned.
        assert_eq!(
            input(&format!("-A INPUT {condition} -j DROP")),
            ["low RULE-UNCLEAR 6"],
            "{condition}"
        );
    }
    assert_eq!(
        input("-A INPUT -j NFQUEUE --queue-num 0\n-A INPUT -j ACCEPT"),
        ["medium CHAIN-UNCLEAR 6", "low RULE-UNCLEAR 6"]
    );
}

#[test]
fn forwarding() {
    let forward = |rules: &str| filter("DROP", "DROP", rules);
    assert_eq!(v4(&forward("-A FORWARD -j ACCEPT")), ["high ACCEPT-ALL 6"]);
    // From the inner network to the outside.
    let router = forward("-A FORWARD -i br0 -o eth0 -j ACCEPT");
    assert_eq!(v4(&router), ["info ACCEPT-INTERFACE 6"]);
    let settings = Settings::new().with_outside_interfaces(&["eth0"]);
    assert!(short(&run(&router, Some(QUIET_V6), &settings)).is_empty());
    // The other direction.
    let open = forward("-A FORWARD -i eth0 -o br0 -j ACCEPT");
    assert_eq!(
        short(&run(&open, Some(QUIET_V6), &settings)),
        ["high ACCEPT-ALL 6"]
    );
    assert_eq!(
        v4(&forward("-A FORWARD -d 192.0.2.0/24 -j ACCEPT")),
        ["medium ACCEPT-DESTINATION 6"]
    );
    // The way out of the inner network does not hide it.
    assert_eq!(
        v4(&forward("-A FORWARD -i br0 -j ACCEPT\n-A FORWARD -d 192.0.2.0/24 -j ACCEPT")),
        ["info ACCEPT-INTERFACE 6", "medium ACCEPT-DESTINATION 7"]
    );
    // One protocol, one port, and one port behind a call.
    assert_eq!(
        v4(&forward("-A FORWARD -d 192.0.2.0/24 -p tcp -j ACCEPT")),
        ["medium PORT-RANGE 6"]
    );
    assert_eq!(
        v4(&forward("-A FORWARD -d 192.0.2.9/32 -p tcp -m tcp --dport 22 -j ACCEPT")),
        ["medium PORT-OPEN 6"]
    );
    let call = "-A FORWARD -d 192.0.2.9/32 -j sub\n-A sub -p tcp -m tcp --dport 22 -j ACCEPT";
    assert_eq!(v4(&forward(call)), ["medium PORT-OPEN 7"]);
    assert_eq!(
        v4(&forward("-A FORWARD -p tcp -m tcp --dport 23 -j ACCEPT")),
        ["high PORT-OPEN 6"]
    );
}

#[test]
fn output_is_only_information() {
    let text = QUIET_V4.replace(":OUTPUT DROP", ":OUTPUT ACCEPT");
    assert_eq!(v4(&text), ["info POLICY-OPEN 4"]);
}
