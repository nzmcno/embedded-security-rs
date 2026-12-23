//! Whole texts, as they may be found on a router. All are made up.

mod common;

use common::{list, run, setup, version};
use embedded_sec_miniupnpd_config_audit::{Firewall, Network, Setup, Severity};

/// The setup that the README recommends.
const RECOMMENDED: &str = "\
ext_ifname=wan0
listening_ip=br-lan
enable_upnp=yes
enable_natpmp=yes
secure_mode=yes
clean_ruleset_interval=600
uuid=0f3a5c1e-7b2d-4e6f-8a9b-0c1d2e3f4a5b

# Nothing for the camera
deny 0-65535 192.168.1.60/32 0-65535
# Remote control and administration
deny 0-65535 0.0.0.0/0 3389
deny 0-65535 0.0.0.0/0 5900
deny 0-65535 0.0.0.0/0 8080
deny 0-65535 0.0.0.0/0 8443
allow 1024-65535 192.168.1.0/24 1024-65535
deny 0-65535 0.0.0.0/0 0-65535
";

fn home() -> Network {
    Network::new([192, 168, 1, 0], 24).expect("the prefix is valid")
}

#[test]
fn recommended() {
    let home = [home()];
    let known = setup()
        .with_firewall(Firewall::Netfilter)
        .with_home_networks(&home);
    assert_eq!(
        list(RECOMMENDED, &known),
        ["info UPD-PROTOCOLS-BOTH -", "info UPD-IPV6-NO-RULES -"]
    );
    // Nothing is stated.
    assert_eq!(
        list(RECOMMENDED, &Setup::unknown()),
        [
            "info UPD-PROTOCOLS-BOTH -",
            "info UPD-VERSION-UNKNOWN -",
            "info UPD-IPV6-NO-RULES -",
        ]
    );
}

/// Common on routers: wide rules, but with an end.
#[test]
fn usual_router() {
    let text = "\
ext_ifname=wan0
listening_ip=br-lan
port=5000
enable_natpmp=yes
enable_upnp=yes
secure_mode=yes
system_uptime=yes
clean_ruleset_threshold=20
clean_ruleset_interval=600
lease_file=/var/run/miniupnpd.leases
upnp_forward_chain=UPNP
upnp_nat_chain=UPNP
serial=12345678
model_number=1
uuid=0f3a5c1e-7b2d-4e6f-8a9b-0c1d2e3f4a5b
allow 1024-65535 0.0.0.0/0 1024-65535
deny 0-65535 0.0.0.0/0 0-65535
";
    assert_eq!(
        list(text, &setup()),
        [
            "info UPD-OPTION-BUILD 10",
            "info UPD-PROTOCOLS-BOTH -",
            "info UPD-IPV6-NO-RULES -",
            "info UPD-DEVICE-DATA 13",
            "info UPD-ALLOW-WIDE 16",
            "info UPD-ALLOW-INNER-ADMIN 16",
        ]
    );
}

/// A router that nobody has looked after.
#[test]
fn careless_router() {
    let text = "\
ext_ifname=ppp0
listening_ip=192.168.0.1
enable_natpmp=yes
secure_mode=no
";
    assert_eq!(
        list(text, &version(2, 1, 0)),
        [
            "info UPD-PROTOCOLS-BOTH -",
            "medium UPD-VERSION-UPNP -",
            "medium UPD-VERSION-PCP -",
            "medium UPD-SECURE-MODE-OFF 4",
            "info UPD-IPV6-NO-RULES -",
            "low UPD-LISTEN-ADDRESS 2",
            "low UPD-CLEAN-OFF -",
            "low UPD-UUID-EXAMPLE -",
            "high UPD-RULES-NONE -",
        ]
    );
}

/// The settings of a firewall with pf.
#[test]
fn router_with_pf() {
    let text = "\
ext_ifname=em0
listening_ip=em1
anchor=upnp
enable_upnp=no
enable_natpmp=yes
clean_ruleset_interval=600
min_lifetime=120
max_lifetime=86400
allow 5060 192.168.1.20/32 5060
allow 10000-10100 192.168.1.20/32 10000-10100
deny 0-65535 0.0.0.0/0 0-65535
";
    let home = [home()];
    let known = setup()
        .with_firewall(Firewall::Pf)
        .with_home_networks(&home);
    assert_eq!(list(text, &known), ["info UPD-IPV6-NO-RULES -"]);
}

#[test]
fn example() {
    let home = [home()];
    let known = version(2, 3, 3)
        .with_firewall(Firewall::Netfilter)
        .with_home_networks(&home);
    let text = include_str!("../examples/miniupnpd.conf");
    assert_eq!(
        list(text, &known),
        [
            "low UPD-VALUE-INVALID 5",
            "medium UPD-RULE-MASK-MISSING 18",
            "info UPD-OPTION-BUILD 8",
            "info UPD-PROTOCOLS-BOTH -",
            "medium UPD-VERSION-UPNP -",
            "medium UPD-SECURE-MODE-OFF -",
            "info UPD-IPV6-NO-RULES -",
            "low UPD-CLEAN-OFF -",
            "medium UPD-PATH-TEMPORARY 8",
            "low UPD-UUID-EXAMPLE 9",
            "high UPD-RULES-OPEN-END -",
            "low UPD-DENY-PARTLY 14 <12",
            "low UPD-ALLOW-OUTER-LOW 16",
            "low UPD-ALLOW-INNER-LOW 16",
            "info UPD-ALLOW-INNER-ADMIN 12",
        ]
    );
    assert_eq!(run(text, &known).highest_severity(), Some(Severity::High));
}
