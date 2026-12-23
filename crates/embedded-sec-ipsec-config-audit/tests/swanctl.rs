//! `swanctl.conf`. Expected findings were derived by hand from the README.

mod common;

use common::{check_alone, check_swanctl, list, newest, swanctl, SWANCTL};
use embedded_sec_ipsec_config_audit::{Format, Policy, Version};

#[test]
fn a_clean_text() {
    for policy in [Policy::new(), newest()] {
        assert!(list(&[(Format::Swanctl, SWANCTL)], policy).is_empty());
    }
}

#[test]
fn versions_of_ike() {
    check_swanctl(
        Policy::new(),
        &[
            (3, "", &["low IPS-IKEV1 2"]),
            (3, "version = 0", &["low IPS-IKEV1 3"]),
            (3, "version = 1", &["low IPS-IKEV1 3"]),
            (3, "version = two", &["medium IPS-VALUE-MALFORMED 3", "low IPS-IKEV1 3"]),
            (3, "aggressive = no\nversion = 2", &[]),
            (3, "version = 2\naggressive = yes", &["low IPS-NO-EFFECT 4"]),
            (
                3,
                "version = 1\naggressive = yes",
                &["low IPS-IKEV1 3", "low IPS-AGGRESSIVE-MODE 4"],
            ),
        ],
    );
    let ikev2 = Policy::new().with_version(Version::new(6, 1, 0));
    check_swanctl(ikev2, &[(3, "", &[]), (3, "version = 0", &["low IPS-IKEV1 3"])]);
}

#[test]
fn aggressive_mode_with_a_shared_key() {
    let config = SWANCTL
        .replace("version = 2", "version = 1\n aggressive = yes")
        .replace("auth = pubkey", "auth = psk");
    assert_eq!(
        list(&[(Format::Swanctl, config.as_str())], newest()),
        [
            "low IPS-IKEV1 3",
            "high IPS-AGGRESSIVE-PSK 4",
            "info IPS-PSK-NOT-SEEN 8",
        ]
    );
}

#[test]
fn proposals() {
    check_swanctl(
        Policy::new(),
        &[
            (5, "", &["medium IPS-PROPOSAL-DEFAULT 2"]),
            (
                5,
                "proposals = aes256-sha256-ecp384,default",
                &["medium IPS-PROPOSAL-DEFAULT 5"],
            ),
            (
                5,
                "proposals = aes256-sha256-ecp384, aes256-sha1-modp1024",
                &["medium IPS-GROUP-WEAK 5", "info IPS-SHA1 5"],
            ),
            (18, "", &["low IPS-NO-PFS 16", "medium IPS-PROPOSAL-DEFAULT 16"]),
            (18, "esp_proposals = aes256gcm16", &["low IPS-NO-PFS 18"]),
            (
                18,
                "ah_proposals = sha256-ecp384",
                &["high IPS-NO-ENCRYPTION 18"],
            ),
            (
                18,
                "ah_proposals = sha256-ecp384\nesp_proposals = 3des-sha256-ecp384",
                &["high IPS-NO-ENCRYPTION 18", "medium IPS-CIPHER-SMALL-BLOCK 19"],
            ),
        ],
    );
    let better = Policy::new().with_version(Version::new(5, 9, 14));
    check_swanctl(better, &[(5, "", &["low IPS-PROPOSAL-DEFAULT 2"])]);
    check_swanctl(newest(), &[(5, "", &[]), (18, "", &["low IPS-NO-PFS 16"])]);
}

/// Algorithms that nobody may choose any more, and proposals that lack a part.
#[test]
fn bad_proposals() {
    check_swanctl(
        newest(),
        &[
            (5, "proposals = des-sha256-ecp384", &["high IPS-CIPHER-BROKEN 5"]),
            (5, "proposals = aes256-sha256-modp768", &["high IPS-GROUP-BROKEN 5"]),
            (5, "proposals = aes256-sha256-modp1536", &["low IPS-GROUP-OLD 5"]),
            (5, "proposals = aes256-md5-ecp384", &["low IPS-MD5 5"]),
            (5, "proposals = aes256gcm16-ecp384", &["medium IPS-PROPOSAL-INCOMPLETE 5"]),
            (18, "esp_proposals = null-sha256-ecp384", &["high IPS-NO-ENCRYPTION 18"]),
            (18, "esp_proposals = aes256-ecp384", &["high IPS-NO-INTEGRITY 18"]),
            (18, "esp_proposals = aes256gcm8-ecp384", &["info IPS-SHORT-TAG 18"]),
        ],
    );
}

#[test]
fn peers() {
    check_swanctl(
        Policy::new(),
        &[
            // Any method: the name is still limited.
            (11, "", &["medium IPS-PEER-ANY-METHOD 10"]),
            (11, "auth = any", &["medium IPS-PEER-ANY-METHOD 11"]),
            (12, "", &["high IPS-PEER-ANY-NAME 11"]),
            (12, "id = %any", &["high IPS-PEER-ANY-NAME 11"]),
            (12, "id =", &["high IPS-PEER-ANY-NAME 11"]),
            (12, "id = 0.0.0.0/0", &["high IPS-PEER-ANY-NAME 11"]),
            (12, "id = fqdn:*", &["high IPS-PEER-ANY-NAME 11"]),
            (12, "certs = gw.pem", &[]),
            (12, "cacerts = ca.pem", &["high IPS-PEER-ANY-NAME 11"]),
            (12, "cacert1 {\n file = ca.pem\n}", &["high IPS-PEER-ANY-NAME 11"]),
            (12, "cert1 {\n file = gw.pem\n}", &[]),
            (12, "groups = gateways", &[]),
            (13, "", &["low IPS-NO-REVOCATION 10"]),
            (13, "revocation = relaxed", &["low IPS-NO-REVOCATION 13"]),
            (13, "revocation = ifuri", &["info IPS-NO-REVOCATION 13"]),
            (13, "certs = gw.pem", &[]),
            (
                11,
                "auth = rsa-1024-sha1",
                &["medium IPS-WEAK-SIGNATURE 11", "medium IPS-WEAK-KEY 11"],
            ),
            (11, "auth = rsa-3072-sha256-ike:rsa/pss-sha256", &[]),
            (
                11,
                "auth = rsa-3072-sha256-ike:rsa-sha1",
                &["medium IPS-WEAK-SIGNATURE 11"],
            ),
            (
                11,
                "auth = pubkye",
                &["medium IPS-VALUE-MALFORMED 11", "medium IPS-PEER-ANY-METHOD 11"],
            ),
        ],
    );
    check_swanctl(newest(), &[(11, "", &[])]);
    // Peers from anywhere.
    let anywhere = swanctl(4, "").replace("id = gw.example", "");
    assert_eq!(
        list(&[(Format::Swanctl, anywhere.as_str())], Policy::new()),
        ["low IPS-PEER-ANY-NAME 11"]
    );
}

#[test]
fn a_connection_without_a_remote_section() {
    let without = |addresses: &str| {
        format!(
            "connections {{\n a {{\n version = 2\n {addresses}\n \
             proposals = aes256-sha256-ecp384\n }}\n}}\n"
        )
    };
    let config = without("remote_addrs = 192.0.2.1");
    assert_eq!(
        list(&[(Format::Swanctl, config.as_str())], Policy::new()),
        ["high IPS-PEER-UNDEFINED 2"]
    );
    let config = without("");
    assert_eq!(
        list(&[(Format::Swanctl, config.as_str())], Policy::new()),
        ["medium IPS-PEER-UNDEFINED 2"]
    );
}

#[test]
fn passwords() {
    // As a client: the server must show a certificate first.
    check_swanctl(newest(), &[(7, "auth = eap-mschapv2", &[])]);
    let client = swanctl(7, "auth = eap-mschapv2").replace("auth = pubkey", "auth = psk");
    assert_eq!(
        list(&[(Format::Swanctl, client.as_str())], newest()),
        ["high IPS-EAP-UNPROTECTED 7", "info IPS-PSK-NOT-SEEN 11"]
    );
    // As a server.
    check_swanctl(
        newest(),
        &[
            (11, "auth = eap-tls", &[]),
            (11, "auth = eap-radius", &[]),
            (11, "auth = eap-md5", &["low IPS-EAP-PASSWORD 11"]),
            (11, "auth = xauth-pam", &["low IPS-XAUTH 11"]),
            (11, "auth = xauth-noauth", &["medium IPS-XAUTH-UNCHECKED 11"]),
        ],
    );
    let server = swanctl(11, "auth = eap-radius").replace("auth = pubkey", "auth = psk");
    assert_eq!(
        list(&[(Format::Swanctl, server.as_str())], newest()),
        ["high IPS-EAP-UNPROTECTED 11", "info IPS-PSK-NOT-SEEN 7"]
    );
}

#[test]
fn a_shared_key_for_everybody() {
    let config = swanctl(4, "")
        .replace("auth = pubkey", "auth = psk")
        .replace("id = gw.example", "");
    let secret = "secrets {\n ike-1 {\n secret = \"synthetic value for this test only\"\n }\n}\n";
    let config = config + secret;
    assert_eq!(
        list(&[(Format::Swanctl, config.as_str())], newest()),
        [
            "medium IPS-PSK-SHARED 11",
            "low IPS-SECRET-ANY-PEER 25",
            "info IPS-SECRET-IN-TEXT 26",
        ]
    );
}

#[test]
fn traffic() {
    check_swanctl(
        newest(),
        &[
            // Everything goes to the known gateway.
            (17, "remote_ts = 0.0.0.0/0,::/0", &[]),
            (17, "local_ts = 0.0.0.0/0", &["low IPS-LOCAL-OPEN 17"]),
            (17, "local_ts = 0.0.0.0/1,128.0.0.0/1", &["low IPS-LOCAL-OPEN 17"]),
            (17, "local_ts = ::/0\nif_id_in = 5", &["info IPS-LOCAL-OPEN 17"]),
            (17, "local_ts = ::/0\nif_id_in = 0", &["low IPS-LOCAL-OPEN 17"]),
            (17, "local_ts = ::/0\nmark_in = 0/0xffffffff", &["low IPS-LOCAL-OPEN 17"]),
            // These say nothing about traffic that comes in.
            (17, "local_ts = ::/0\nif_id_out = 5", &["low IPS-LOCAL-OPEN 17"]),
            (17, "local_ts = ::/0\ninterface = eth0", &["low IPS-LOCAL-OPEN 17"]),
            (17, "remote_ts = 10.0.0.0/33", &["medium IPS-VALUE-MALFORMED 17"]),
            (17, "mode = transport", &["info IPS-TRANSPORT-MODE 17"]),
            (17, "mode = tunel", &["medium IPS-VALUE-MALFORMED 17"]),
            (17, "policies = no", &["medium IPS-NO-POLICIES 17"]),
            (17, "policies = maybe", &[
                "medium IPS-VALUE-MALFORMED 17",
                "medium IPS-NO-POLICIES 17",
            ]),
            (17, "replay_window = 0", &["medium IPS-NO-REPLAY-PROTECTION 17"]),
            (17, "replay_window = 64", &[]),
            (17, "rekey_time = 0", &["low IPS-NO-REKEY 16"]),
            (17, "rekey_time = 0\nlife_time = 1h", &[]),
            (17, "life_time = 0", &["low IPS-NO-REKEY 16"]),
            (17, "life_time = 0\nrekey_time = 1h", &[]),
            (17, "copy_dscp = yes", &["info IPS-RISKY-SWITCH 17"]),
            (17, "updown = /usr/lib/ipsec/updown", &["info IPS-PROGRAM 17"]),
            (
                17,
                "updown = /tmp/updown",
                &["medium IPS-FILE-REPLACEABLE 17", "info IPS-PROGRAM 17"],
            ),
            (17, "copy_df = no", &[]),
            (17, "remote_tss = 10.0.0.0/8", &["medium IPS-SETTING-UNKNOWN 17"]),
            (19, "", &["low IPS-NO-TRAP 16"]),
            (19, "start_action = start", &["low IPS-NO-TRAP 19"]),
            (19, "start_action = trap|start", &[]),
            // Only an interface for outgoing traffic holds it back.
            (19, "if_id_out = 5", &[]),
            (19, "if_id_out = %unique", &[]),
            (19, "if_id_in = 5", &["low IPS-NO-TRAP 16"]),
            (19, "interface = eth0", &["low IPS-NO-TRAP 16"]),
            (19, "mark_out = 42", &["info IPS-NO-TRAP 16"]),
            (3, "version = 2\nif_id_out = 5\nif_id_in = 5", &[]),
            (19, "start_action = strat", &[
                "medium IPS-VALUE-MALFORMED 19",
                "low IPS-NO-TRAP 19",
            ]),
        ],
    );
    let anywhere = swanctl(4, "").replace("10.0.0.0/16", "0.0.0.0/0");
    assert_eq!(
        list(&[(Format::Swanctl, anywhere.as_str())], newest()),
        ["medium IPS-REMOTE-OPEN 17"]
    );
    let network = anywhere.replace("version = 2", "version = 2\nremote_addrs = 192.0.2.0/24");
    assert_eq!(
        list(&[(Format::Swanctl, network.as_str())], newest()),
        ["medium IPS-REMOTE-OPEN 18"]
    );
}

#[test]
fn an_interface_of_the_connection() {
    let base = swanctl(3, "version = 2\nif_id_out = 5");
    let without_trap = base.replace("start_action = trap", "");
    assert!(list(&[(Format::Swanctl, without_trap.as_str())], newest()).is_empty());
    // The child has its own value.
    let config = base.replace("start_action = trap", "if_id_out = 0");
    assert_eq!(
        list(&[(Format::Swanctl, config.as_str())], newest()),
        ["low IPS-NO-TRAP 17"]
    );
}

/// The device connects to the gateway and lets in others, too.
#[test]
fn a_gateway_next_to_other_addresses() {
    for others in ["%any", "0.0.0.0/0", "192.0.2.0/24"] {
        let config = swanctl(4, &format!("remote_addrs = gw.example, {others}"));
        let without_name = config.replace("id = gw.example", "");
        assert_eq!(
            list(&[(Format::Swanctl, without_name.as_str())], newest()),
            ["high IPS-PEER-ANY-NAME 11"],
            "{others}"
        );
        let without_trap = config.replace("start_action = trap", "");
        assert_eq!(
            list(&[(Format::Swanctl, without_trap.as_str())], newest()),
            ["low IPS-NO-TRAP 16"],
            "{others}"
        );
    }
    // A device cannot connect to a network by itself.
    let config = swanctl(4, "remote_addrs = 192.0.2.0/24")
        .replace("id = gw.example", "")
        .replace("start_action = trap", "");
    assert_eq!(
        list(&[(Format::Swanctl, config.as_str())], newest()),
        ["low IPS-PEER-ANY-NAME 11"]
    );
    let config = config.replace("auth = pubkey", "auth = psk");
    assert_eq!(
        list(&[(Format::Swanctl, config.as_str())], newest()),
        ["medium IPS-PSK-SHARED 11", "info IPS-PSK-NOT-SEEN 7"]
    );
}

#[test]
fn shunts() {
    let shunt = |settings: &str| {
        let config = format!("connections {{\n a {{\n children {{\n b {{\n{settings}\n}}\n}}\n}}\n}}\n");
        list(&[(Format::Swanctl, config.as_str())], Policy::new())
    };
    let trap = "start_action = trap\n";
    assert_eq!(
        shunt(&format!("mode = pass\n{trap}remote_ts = 0.0.0.0/0")),
        ["medium IPS-BYPASS 5"]
    );
    assert_eq!(
        shunt(&format!("mode = pass\n{trap}remote_ts = 192.0.2.0/24")),
        ["low IPS-BYPASS 5"]
    );
    assert!(shunt(&format!("mode = pass\n{trap}remote_ts = 127.0.0.1")).is_empty());
    assert!(shunt(&format!("mode = drop\n{trap}remote_ts = 0.0.0.0/0")).is_empty());
    // Without a trap, loading the settings does not install the rule.
    assert_eq!(
        shunt("mode = drop\nremote_ts = 0.0.0.0/0"),
        ["medium IPS-RULE-NOT-INSTALLED 5"]
    );
    assert_eq!(
        shunt("mode = pass\nremote_ts = 192.0.2.0/24\nstart_action = start"),
        ["low IPS-BYPASS 5", "low IPS-RULE-NOT-INSTALLED 5"]
    );
}

#[test]
fn further_settings_of_a_connection() {
    check_swanctl(
        newest(),
        &[
            (3, "version = 2\nrekey_time = 0", &["low IPS-NO-REKEY 2"]),
            (3, "version = 2\nrekey_time = 0s\nreauth_time = 4h", &[]),
            (
                3,
                "version = 2\nrekey_time = soon",
                &["medium IPS-VALUE-MALFORMED 4", "low IPS-NO-REKEY 2"],
            ),
            (3, "version = 2\nppk_id = a", &["low IPS-PPK-OPTIONAL 4"]),
            (3, "version = 2\nppk_id = a\nppk_required = yes", &[]),
            (3, "version = 2\nmediation = yes", &["info IPS-NOT-JUDGED 4"]),
            (3, "version = 2\nmobike = no", &[]),
            (3, "version = 2\nesp_proposals = a", &["medium IPS-SETTING-UNKNOWN 4"]),
            // A second round for the peer.
            (
                3,
                "version = 2\nremote-2 {\n}",
                &["high IPS-PEER-ANY-NAME 4", "low IPS-NO-REVOCATION 4"],
            ),
            (3, "version = 2\nchild {\n}", &["medium IPS-SETTING-UNKNOWN 4"]),
        ],
    );
}

#[test]
fn inherited_settings() {
    let config = format!(
        "base {{\n proposals = aes128-sha256-modp1024\n}}\n{}",
        SWANCTL
            .replace("gateway {", "gateway : base {")
            .replace("    proposals = aes256gcm16-prfsha384-ecp384\n", "")
    );
    assert_eq!(
        list(&[(Format::Swanctl, config.as_str())], newest()),
        ["medium IPS-GROUP-WEAK 2"]
    );
    // The own setting wins.
    let config = format!(
        "base {{\n proposals = aes128-sha256-modp1024\n}}\n{}",
        SWANCTL.replace("gateway {", "gateway : base {")
    );
    assert!(list(&[(Format::Swanctl, config.as_str())], newest()).is_empty());
    let config = SWANCTL.replace("gateway {", "gateway : missing {");
    assert_eq!(
        list(&[(Format::Swanctl, config.as_str())], newest()),
        ["medium IPS-REFERENCE-MISSING 2"]
    );
}

#[test]
fn secrets() {
    let no_connection = "info IPS-NO-CONNECTIONS -";
    let in_text = "info IPS-SECRET-IN-TEXT 3";
    check_alone(
        Format::Swanctl,
        newest(),
        &[
            (
                "secrets {\n ike {\n secret = synthetic-value-of-this-test\n id-1 = gw.example\n }\n}\n",
                &[no_connection, in_text],
            ),
            (
                "secrets {\n ike {\n secret = short\n id-1 = gw.example\n }\n}\n",
                &[no_connection, "medium IPS-SECRET-SHORT 3", in_text],
            ),
            (
                "secrets {\n ike {\n secret = 0x0123\n id-1 = gw.example\n id-2 = %any\n }\n}\n",
                &[
                    no_connection,
                    "medium IPS-SECRET-SHORT 3",
                    "low IPS-SECRET-ANY-PEER 2",
                    in_text,
                ],
            ),
            (
                "secrets {\n ike {\n secret =\n id-1 = gw.example\n }\n}\n",
                &[no_connection, "high IPS-SECRET-EMPTY 2"],
            ),
            (
                "secrets {\n ppk {\n secret = 0sAAAAAAAAAAAAAAAAAAAAAA==\n id = a\n }\n}\n",
                &[no_connection, "low IPS-SECRET-SHORT 3", in_text],
            ),
            (
                "secrets {\n eap-1 {\n secret = 0xabcg\n id = a\n }\n}\n",
                &[no_connection, "medium IPS-SECRET-MALFORMED 3", in_text],
            ),
            (
                "secrets {\n private-1 {\n file = a.pem\n secret = a\n }\n}\n",
                &[no_connection, "info IPS-SECRET-IN-TEXT 4"],
            ),
            (
                "secrets {\n rsa {\n file = /tmp/a.pem\n }\n}\n",
                &[no_connection, "medium IPS-FILE-REPLACEABLE 3"],
            ),
            (
                "secrets {\n token {\n handle = 01\n pin = 1234\n }\n}\n",
                &[no_connection, "info IPS-SECRET-IN-TEXT 4"],
            ),
            (
                "secrets {\n psk {\n secret = a\n }\n}\n",
                &[no_connection, "medium IPS-SETTING-UNKNOWN 2"],
            ),
        ],
    );
}

#[test]
fn pools_and_authorities() {
    check_alone(
        Format::Swanctl,
        newest(),
        &[
            (
                "pools {\n a {\n addrs = 10.0.0.0/24\n dns = 10.0.0.1\n 25 = a\n }\n}\n",
                &["info IPS-NO-CONNECTIONS -"],
            ),
            (
                "authorities {\n a {\n cacert = ../a.pem\n url = a\n }\n}\n",
                &[
                    "info IPS-NO-CONNECTIONS -",
                    "medium IPS-SETTING-UNKNOWN 4",
                    "medium IPS-FILE-REPLACEABLE 3",
                ],
            ),
            (
                "connection {\n a = b\n}\n",
                &["medium IPS-SECTION-UNUSED 1", "info IPS-NO-CONNECTIONS -"],
            ),
        ],
    );
}
