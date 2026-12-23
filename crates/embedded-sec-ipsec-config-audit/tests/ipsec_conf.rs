//! `ipsec.conf` and `ipsec.secrets`. Expected findings were derived by hand from the
//! README.

mod common;

use common::{check_alone, check_ipsec, list, newest, replace, IPSEC};
use embedded_sec_ipsec_config_audit::{Format, Policy, Side, Version};

#[test]
fn a_clean_text() {
    for policy in [Policy::new(), newest()] {
        assert!(list(&[(Format::IpsecConf, IPSEC)], policy).is_empty());
    }
}

#[test]
fn suites() {
    check_ipsec(
        Policy::new(),
        &[
            (
                10,
                "  ike=aes256gcm16-prfsha384-ecp384",
                &["medium IPS-PROPOSAL-NOT-STRICT 10"],
            ),
            (10, "", &["medium IPS-PROPOSAL-NOT-STRICT 3"]),
            (
                10,
                "  ike=aes128-sha256-ecp256,3des-sha1-modp1024!",
                &["medium IPS-CIPHER-SMALL-BLOCK 10", "medium IPS-GROUP-WEAK 10", "info IPS-SHA1 10"],
            ),
            // The mark only counts at the end.
            (
                10,
                "  ike=aes128-sha256!-ecp256",
                &["medium IPS-ALGORITHM-UNKNOWN 10", "medium IPS-PROPOSAL-NOT-STRICT 10"],
            ),
            (10, "  ike=default!", &["medium IPS-ALGORITHM-UNKNOWN 10"]),
            (
                11,
                "  esp=aes256gcm16-ecp384",
                &["medium IPS-PROPOSAL-NOT-STRICT 11", "low IPS-NO-PFS 11"],
            ),
            (11, "", &["medium IPS-PROPOSAL-NOT-STRICT 3", "low IPS-NO-PFS 3"]),
            (11, "  ah=sha256-ecp384!", &["high IPS-NO-ENCRYPTION 11"]),
        ],
    );
    let not_strict = "  ike=aes256gcm16-prfsha384-ecp384";
    let better = Policy::new().with_version(Version::new(5, 9, 14));
    check_ipsec(better, &[(10, not_strict, &["low IPS-PROPOSAL-NOT-STRICT 10"])]);
    check_ipsec(newest(), &[(10, not_strict, &["info IPS-PROPOSAL-NOT-STRICT 10"])]);
}

#[test]
fn peers() {
    check_ipsec(
        newest(),
        &[
            // Both versions are accepted without the setting.
            (5, "", &["low IPS-IKEV1 3"]),
            (5, "  keyexchange=ike", &["low IPS-IKEV1 5"]),
            (5, "  keyexchange=ikev2\n  aggressive=yes", &["low IPS-NO-EFFECT 6"]),
            // The host name stands in for the identity.
            (8, "", &[]),
            (8, "  rightid=%any", &["high IPS-PEER-ANY-NAME 3"]),
            (8, "  rightid=\"%*\"", &["high IPS-PEER-ANY-NAME 3"]),
            (8, "  rightid=0.0.0.0/0", &["high IPS-PEER-ANY-NAME 3"]),
            (8, "  rightid=%gw.example", &[]),
            (8, "  rightid=%any\n  rightcert=gw.pem", &[]),
            (8, "  rightid=%any\n  rightgroups=gateways", &[]),
            (8, "  rightauth=any", &["medium IPS-PEER-ANY-METHOD 8"]),
            (8, "  rightauth=eap-mschapv2", &["low IPS-EAP-PASSWORD 8"]),
            (
                8,
                "  leftauth=psk\n  rightauth=eap-radius",
                &["high IPS-EAP-UNPROTECTED 9", "info IPS-PSK-NOT-SEEN 8"],
            ),
            (8, "  rightauth2=xauth", &["low IPS-XAUTH 8"]),
            (8, "  authby=xauthrsasig\n  xauth=server", &["low IPS-XAUTH 8"]),
            (8, "  authby=xauthrsasig", &[]),
            (8, "  authby=secret", &["info IPS-PSK-NOT-SEEN 8"]),
            (
                8,
                "  authby=all",
                &["medium IPS-VALUE-MALFORMED 8", "medium IPS-PEER-ANY-METHOD 8"],
            ),
            (8, "  authby=never", &[]),
            (
                8,
                "  authby=never\n  rightauth=any",
                &["medium IPS-PEER-ANY-METHOD 9"],
            ),
            (2, "", &["low IPS-NO-REVOCATION 3"]),
            (2, "  strictcrlpolicy=no", &["low IPS-NO-REVOCATION 2"]),
            (2, "  strictcrlpolicy=ifuri", &["info IPS-NO-REVOCATION 2"]),
        ],
    );
}

#[test]
fn peers_from_anywhere() {
    for (address, expected) in [
        ("", "low IPS-PEER-ANY-NAME 3"),
        ("  right=%any", "low IPS-PEER-ANY-NAME 3"),
        ("  right=192.0.2.0/24", "low IPS-PEER-ANY-NAME 3"),
        // This device connects to the gateway and takes everybody for it.
        ("  right=gw.example\n  rightallowany=yes", "high IPS-PEER-ANY-NAME 3"),
        ("  right=%gw.example", "high IPS-PEER-ANY-NAME 3"),
        ("  right=gw.example,%any", "high IPS-PEER-ANY-NAME 3"),
    ] {
        let config = replace(IPSEC, 7, address).replace("  rightid=gw.example", "");
        assert_eq!(
            list(&[(Format::IpsecConf, config.as_str())], newest()),
            [expected],
            "{address}"
        );
    }
    let config = replace(IPSEC, 7, "  authby=psk").replace("  rightid=gw.example", "");
    let config = config.replace("  leftcert=device.pem", "");
    let secret = ": PSK \"synthetic value for this test only\"\n";
    assert_eq!(
        list(
            &[(Format::IpsecConf, config.as_str()), (Format::IpsecSecrets, secret)],
            newest()
        ),
        [
            "medium IPS-PSK-SHARED 7",
            "low IPS-SECRET-ANY-PEER 1",
            "info IPS-SECRET-IN-TEXT 1",
        ]
    );
}

/// The device is the gateway on the right, and a pre-shared key is open to everybody.
#[test]
fn this_device_on_the_right() {
    let config = "\
conn devices
  auto=route
  keyexchange=ikev2
  left=%any
  leftauth=psk
  leftsubnet=0.0.0.0/0
  right=192.0.2.1
  rightauth=pubkey
  rightcert=device.pem
  ike=aes256gcm16-prfsha384-ecp384!
  esp=aes256gcm16-ecp384!
";
    let result = |policy: Policy| list(&[(Format::IpsecConf, config)], policy);
    assert_eq!(
        result(newest().with_own_side(Side::Right)),
        [
            "medium IPS-REMOTE-OPEN 6",
            "medium IPS-PSK-SHARED 5",
            "info IPS-PSK-NOT-SEEN 5",
        ]
    );
    // The other way round, the certificate is that of the peer.
    let left = ["low IPS-LOCAL-OPEN 6", "info IPS-PSK-NOT-SEEN 5"];
    assert_eq!(result(newest()), left);
    assert_eq!(result(newest().with_own_side(Side::Left)), left);

    // An address on the left could be that of the peer.
    let config = replace(IPSEC, 6, "  leftcert=device.pem\n  left=192.0.2.1");
    let sources = [(Format::IpsecConf, config.as_str())];
    assert_eq!(list(&sources, newest()), ["info IPS-SIDES-ASSUMED 7"]);
    assert!(list(&sources, newest().with_own_side(Side::Left)).is_empty());
    check_ipsec(newest(), &[(6, "  leftcert=device.pem\n  left=%defaultroute", &[])]);
}

#[test]
fn a_value_over_two_lines() {
    let value = "  esp=\"aes256gcm16-ecp384,\\\naes128gcm16-ecp256\"";
    check_ipsec(
        newest(),
        &[(
            11,
            value,
            &[
                "high IPS-QUOTE-OPEN 11",
                // Behind the comma, the first line has nothing more.
                "medium IPS-ALGORITHM-UNKNOWN 11",
                "low IPS-NO-PFS 11",
                "info IPS-PROPOSAL-NOT-STRICT 11",
            ],
        )],
    );
}

#[test]
fn traffic_and_the_rest() {
    check_ipsec(
        newest(),
        &[
            (9, "  rightsubnet=0.0.0.0/0", &[]),
            (9, "  leftsubnet=0.0.0.0/0", &["low IPS-LOCAL-OPEN 9"]),
            (9, "  leftsubnet=::/0\n  mark=42", &["info IPS-LOCAL-OPEN 9"]),
            (9, "  type=transport", &["info IPS-TRANSPORT-MODE 9"]),
            (9, "  type=passthrough", &["low IPS-BYPASS 9"]),
            (9, "  type=drop", &[]),
            (4, "  auto=add\n  type=drop", &["medium IPS-RULE-NOT-INSTALLED 5"]),
            (
                4,
                "  auto=start\n  type=passthrough",
                &["low IPS-BYPASS 5", "low IPS-RULE-NOT-INSTALLED 5"],
            ),
            (9, "  type=beet", &["medium IPS-VALUE-MALFORMED 9"]),
            (9, "  installpolicy=no", &["medium IPS-NO-POLICIES 9"]),
            (9, "  replay_window=-1", &[]),
            (9, "  replay_window=0", &["medium IPS-NO-REPLAY-PROTECTION 9"]),
            (9, "  rekey=no", &["low IPS-NO-REKEY 9"]),
            (9, "  lifetime=0", &["low IPS-NO-REKEY 9"]),
            (9, "  mediation=yes", &["info IPS-NOT-JUDGED 9"]),
            (9, "  leftupdown=/etc/updown", &["info IPS-PROGRAM 9"]),
            (
                9,
                "  rightcert=/tmp/gw.pem",
                &["medium IPS-FILE-REPLACEABLE 9"],
            ),
            (9, "  pfs=no", &["medium IPS-SETTING-UNKNOWN 9"]),
            (4, "  auto=start", &["low IPS-NO-TRAP 4"]),
            // Marked packets without a tunnel are not always held back.
            (4, "  auto=start\n  mark=42", &["info IPS-NO-TRAP 4"]),
            (4, "  auto=start\n  mark_in=42", &["low IPS-NO-TRAP 4"]),
            (4, "  auto=ignore", &["info IPS-NOT-LOADED 3"]),
            (4, "", &["info IPS-NOT-LOADED 3"]),
            (
                4,
                "  auto=rout",
                &["medium IPS-VALUE-MALFORMED 4", "low IPS-NO-TRAP 4"],
            ),
        ],
    );
}

#[test]
fn setup() {
    check_ipsec(
        newest(),
        &[
            (2, "  strictcrlpolicy=yes\n  charondebug=\"ike 2, knl -1\"", &[]),
            (
                2,
                "  strictcrlpolicy=yes\n  charondebug=\"ike 4, enc 3\"",
                &["medium IPS-LOG-SECRETS 3", "low IPS-LOG-RAW 3"],
            ),
            (
                2,
                "  strictcrlpolicy=yes\n  charondebug=\"all 1\"",
                &["medium IPS-VALUE-MALFORMED 3"],
            ),
            (
                2,
                "  strictcrlpolicy=yes\n  plutodebug=all",
                &["medium IPS-SETTING-UNKNOWN 3"],
            ),
        ],
    );
}

#[test]
fn inherited_settings() {
    let with_default = format!("{IPSEC}conn %default\n  aggressive=yes\n");
    assert_eq!(
        list(&[(Format::IpsecConf, with_default.as_str())], newest()),
        ["low IPS-NO-EFFECT 13"]
    );
    let with_also = format!("{IPSEC}  also=base\nconn base\n  rekey=no\n");
    // `base` has no `auto`, but it is there for others.
    assert_eq!(
        list(&[(Format::IpsecConf, with_also.as_str())], newest()),
        ["low IPS-NO-REKEY 14"]
    );
    let missing = format!("{IPSEC}  also=other\n");
    assert_eq!(
        list(&[(Format::IpsecConf, missing.as_str())], newest()),
        ["medium IPS-REFERENCE-MISSING 12"]
    );
}

#[test]
fn authorities() {
    let none = "info IPS-NO-CONNECTIONS -";
    check_alone(
        Format::IpsecConf,
        newest(),
        &[
            ("ca a\n  cacert=a.pem\n  auto=add\n", &[none]),
            (
                "ca a\n  cacert=/tmp/a.pem\n  uri=b\n",
                &["medium IPS-SETTING-UNKNOWN 3", "medium IPS-FILE-REPLACEABLE 2", none],
            ),
        ],
    );
}

#[test]
fn secrets() {
    let in_text = "info IPS-SECRET-IN-TEXT 1";
    check_alone(
        Format::IpsecSecrets,
        Policy::new(),
        &[
            (
                "a.example b.example : PSK \"synthetic value of this test\"\n",
                &[in_text],
            ),
            (
                "a.example : PSK \"synthetic value of this test\"\n",
                &["low IPS-SECRET-ANY-PEER 1", in_text],
            ),
            (
                "a.example %any : PSK \"synthetic value of this test\"\n",
                &["low IPS-SECRET-ANY-PEER 1", in_text],
            ),
            (
                "192.0.2.1 2001:db8::1 : psk \"short\" # comment\n",
                &["medium IPS-SECRET-SHORT 1", in_text],
            ),
            (
                "a.example b.example : PSK \"\"\n",
                &["high IPS-SECRET-EMPTY 1"],
            ),
            (
                "a.example b.example :PSK \"synthetic value of this test\"\n",
                &["medium IPS-LINE-MALFORMED 1", in_text],
            ),
            (
                "a.example b.example : PSK synthetic-value-of-this-test\n",
                &["medium IPS-LINE-MALFORMED 1", in_text],
            ),
            (
                "a.example b.example : PSK 0sAAAAAAAAAAAAAAAAAAAAAA==\n",
                &[in_text],
            ),
            (
                "a.example b.example PSK \"synthetic value of this test\"\n",
                &["medium IPS-LINE-MALFORMED 1"],
            ),
            (
                "a.example b.example : PSK \"synthetic value of this test\n",
                &["high IPS-QUOTE-OPEN 1", in_text],
            ),
            ("a : EAP \"short\"\n", &["low IPS-SECRET-SHORT 1", in_text]),
            ("a : XAUTH \"long enough 1\"\n", &[in_text]),
            (": RSA a.pem\n", &[]),
            (": RSA a.pem %prompt\n", &[]),
            (": RSA a.pem \"a\"\n", &[in_text]),
            (": ECDSA /tmp/a.pem\n", &["medium IPS-FILE-REPLACEABLE 1"]),
            (": P12\n", &["medium IPS-LINE-MALFORMED 1"]),
            (": PIN %smartcard1:50 1234\n", &[in_text]),
            (": BLISS a.pem\n", &["medium IPS-SETTING-UNKNOWN 1"]),
            ("include /etc/ipsec.d/*.secrets\n", &["high IPS-INCLUDE 1"]),
            ("# only a comment\n", &["low IPS-FILE-EMPTY 1"]),
        ],
    );
}
