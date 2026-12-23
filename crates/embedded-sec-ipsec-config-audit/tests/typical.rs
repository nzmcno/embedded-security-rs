//! Whole texts of the kind that devices have, with all their findings.

mod common;

use common::{list, newest, replace, swanctl};
use embedded_sec_ipsec_config_audit::{Format, Policy, Version};

#[test]
fn a_shared_key_for_many_devices() {
    // The text of the example program.
    let config = include_str!("../examples/swanctl.conf");
    let policy = Policy::new().with_version(Version::new(5, 9, 14));
    assert_eq!(
        list(&[(Format::Swanctl, config)], policy),
        [
            "low IPS-LOCAL-OPEN 15",
            "low IPS-NO-PFS 16",
            "info IPS-SHA1 16",
            "low IPS-IKEV1 4",
            "medium IPS-PSK-SHARED 11",
            "medium IPS-CIPHER-SMALL-BLOCK 5",
            "medium IPS-GROUP-WEAK 5",
            "info IPS-SHA1 5",
            "medium IPS-SECRET-SHORT 28",
            "low IPS-SECRET-ANY-PEER 27",
            "info IPS-SECRET-IN-TEXT 28",
        ]
    );
}

/// What the README advises gives no other findings than those it names.
#[test]
fn the_advice_of_the_readme() {
    let config = swanctl(
        20,
        "      }\n      management {\n        mode = pass\n        remote_ts = 192.0.2.0/24\n        \
         start_action = trap\n      }",
    );
    let config = replace(&config, 17, "        remote_ts = 0.0.0.0/0");
    assert_eq!(
        list(&[(Format::Swanctl, config.as_str())], newest()),
        ["low IPS-BYPASS 22"]
    );

    // 43 digits and one `=` stand for 32 bytes.
    let secrets = format!("a.example b.example : PSK 0s{}=\n", "A".repeat(43));
    assert_eq!(
        list(&[(Format::IpsecSecrets, secrets.as_str())], newest()),
        ["info IPS-SECRET-IN-TEXT 1"]
    );
}

/// An old client with a password, in the format that is no longer recommended.
#[test]
fn a_device_with_a_password() {
    let config = "\
config setup

conn %default
  ikelifetime=60m
  keyexchange=ikev2

conn office
  leftauth=eap-mschapv2
  eap_identity=device
  leftsourceip=%config
  right=vpn.example
  rightauth=pubkey
  rightid=%any
  rightsubnet=0.0.0.0/0
  auto=start
";
    let secrets = "device : EAP \"abc\"\n";
    let found = list(
        &[(Format::IpsecConf, config), (Format::IpsecSecrets, secrets)],
        newest(),
    );
    assert_eq!(
        found,
        [
            // Another device of the same authority can take the place of the server.
            "high IPS-PEER-ANY-NAME 12",
            "info IPS-PROPOSAL-NOT-STRICT 7",
            "info IPS-PROPOSAL-NOT-STRICT 7",
            "low IPS-NO-PFS 7",
            "low IPS-NO-TRAP 15",
            "low IPS-SECRET-SHORT 1",
            "low IPS-NO-REVOCATION 12",
            "info IPS-SECRET-IN-TEXT 1",
        ]
    );
}
