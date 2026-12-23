//! Rulesets as ufw and Docker write them, shortened, and port forwards.

mod common;

use common::{run, short, v4, QUIET_V4, QUIET_V6};
use embedded_sec_firewall_ruleset_audit::{Chain, FindingKind, ManagedPort, Settings};

const UFW: &str = "*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:ufw-before-input - [0:0]
:ufw-not-local - [0:0]
:ufw-user-input - [0:0]
:ufw-logging-deny - [0:0]
-A INPUT -j ufw-before-input
-A INPUT -j ufw-user-input
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -m conntrack --ctstate INVALID -j ufw-logging-deny
-A ufw-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw-before-input -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-input -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A ufw-before-input -j ufw-not-local
-A ufw-before-input -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw-logging-deny -m conntrack --ctstate INVALID -m limit --limit 3/min -j RETURN
-A ufw-logging-deny -m limit --limit 3/min -j LOG --log-prefix \"[UFW BLOCK] \"
-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN
-A ufw-not-local -m addrtype --dst-type MULTICAST -j RETURN
-A ufw-not-local -m addrtype --dst-type BROADCAST -j RETURN
-A ufw-not-local -m limit --limit 3/min -j ufw-logging-deny
-A ufw-not-local -j DROP
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
COMMIT
";

const DOCKER: &str = "*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT DROP [0:0]
:DOCKER - [0:0]
:DOCKER-FORWARD - [0:0]
:DOCKER-USER - [0:0]
-A INPUT -i lo -j ACCEPT
-A FORWARD -j DOCKER-USER
-A FORWARD -j DOCKER-FORWARD
-A DOCKER -d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT
-A DOCKER ! -i docker0 -o docker0 -j DROP
-A DOCKER-FORWARD -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A DOCKER-FORWARD -o docker0 -j DOCKER
-A DOCKER-FORWARD -i docker0 -j ACCEPT
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE
-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80
COMMIT
";

#[test]
fn ufw() {
    assert_eq!(
        v4(UFW),
        ["high PORT-OPEN 26", "info POLICY-OPEN 4", "low RULE-UNCLEAR 19"]
    );
    let closed = UFW.replace("--dport 22 -j ACCEPT", "--dport 22 -j DROP");
    assert_eq!(v4(&closed), ["info POLICY-OPEN 4", "low RULE-UNCLEAR 19"]);
}

#[test]
fn docker() {
    let findings = run(DOCKER, Some(QUIET_V6), &Settings::new());
    assert_eq!(
        short(&findings),
        ["info ACCEPT-INTERFACE 15", "info PORT-OPEN 11", "medium MANAGED-FORWARD 26"]
    );
    // The published port of the host is 8080, that of the container 80.
    let forward = FindingKind::ManagedForward(ManagedPort::tcp(80));
    assert_eq!(findings.contains(forward), Some(true));
    let input = FindingKind::PortOpen(Chain::Input, ManagedPort::tcp(8080));
    assert_eq!(findings.contains(input), Some(false));
}

/// Findings for one rule in PREROUTING, which is line 11.
fn nat(rule: &str) -> Vec<String> {
    v4(&format!(
        "{QUIET_V4}*nat\n:PREROUTING ACCEPT [0:0]\n{rule}\nCOMMIT\n"
    ))
}

#[test]
fn port_forwards() {
    let to = "-j DNAT --to-destination 192.168.1.9";
    let forward = |rule: &str| nat(&format!("-A PREROUTING {rule}"));
    assert_eq!(
        forward(&format!("-p tcp -m tcp --dport 8443 {to}:443")),
        ["low PORT-FORWARD 11"]
    );
    // By the port of the gateway or by the new one.
    assert_eq!(
        forward(&format!("-p tcp -m tcp --dport 22 {to}:2022")),
        ["medium MANAGED-FORWARD 11"]
    );
    assert_eq!(
        forward(&format!("-p tcp -m tcp --dport 2022 {to}:22")),
        ["medium MANAGED-FORWARD 11"]
    );
    assert_eq!(
        forward("-p tcp -m tcp --dport 2323 -j REDIRECT --to-ports 23"),
        ["medium MANAGED-FORWARD 11"]
    );
    // Everything that arrives.
    assert_eq!(forward(&format!("-i eth0 {to}")), ["medium FORWARD-ALL 11"]);
    assert_eq!(forward(&format!("-p tcp {to}")), ["medium FORWARD-ALL 11"]);
    // Only from the inner network.
    assert_eq!(
        forward(&format!("-s 192.168.0.0/16 -p tcp --dport 22 {to}")),
        ["info MANAGED-FORWARD 11"]
    );
    assert!(forward(&format!("-i lo -p tcp --dport 22 {to}")).is_empty());
    assert!(forward("-j MARK --set-xmark 0x1/0x1").is_empty());
    // A target that may be a forward.
    assert_eq!(forward("-j NETMAP --to 192.168.1.0/24"), ["low RULE-UNCLEAR 11"]);
}

#[test]
fn forwards_that_are_not_used() {
    let rules = ":x - [0:0]\n-A x -p tcp -m tcp --dport 22 -j DNAT --to-destination 192.168.1.9";
    assert!(nat(rules).is_empty());
}
