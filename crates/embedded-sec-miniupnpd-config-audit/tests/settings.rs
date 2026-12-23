//! Settings behind five quiet lines, so they begin in line 6.

mod common;

use common::{check_settings, list, run, setup, version, DENY, QUIET};
use embedded_sec_miniupnpd_config_audit::{FindingKind, Setup};

#[test]
fn protocols() {
    check_settings(
        &setup(),
        &[
            ("", &[]),
            ("enable_natpmp=yes", &["info UPD-PROTOCOLS-BOTH -"]),
            ("enable_upnp=no", &["info UPD-NOTHING-ENABLED 6"]),
            ("enable_upnp=no\nenable_pcp_pmp=1", &[]),
            // Everything but `yes` switches UPnP off.
            (
                "enable_upnp=on",
                &["low UPD-VALUE-INVALID 6", "info UPD-NOTHING-ENABLED 6"],
            ),
            (
                "pcp_allow_thirdparty=yes",
                &["low UPD-THIRD-PARTY 6"],
            ),
            (
                "enable_natpmp=yes\npcp_allow_thirdparty=yes",
                &["info UPD-PROTOCOLS-BOTH -", "high UPD-THIRD-PARTY 7"],
            ),
        ],
    );
}

#[test]
fn secure_mode_depends_on_the_version() {
    let is_off = |text: &str, setup: Setup<'_>| {
        let text = format!("{DENY}{text}");
        run(&text, &setup).contains(FindingKind::SecureModeOff) == Some(true)
    };
    // Not stated, 2.3.3 and 2.3.4.
    for (text, expected) in [
        ("", [true, true, false]),
        ("secure_mode=yes\n", [false, false, false]),
        ("secure_mode=no\n", [true, true, true]),
        ("secure_mode=yes\nsecure_mode=no\n", [true, false, true]),
        ("secure_mode=no\nsecure_mode=yes\n", [true, false, true]),
        ("secure_mode=YES\n", [true, true, false]),
        ("secure_mode=yes # on\n", [true, true, false]),
        ("#secure_mode=yes\n", [true, true, false]),
        ("enable_upnp=no\n", [false, false, false]),
    ] {
        let found = [
            is_off(text, Setup::unknown()),
            is_off(text, version(2, 3, 3)),
            is_off(text, version(2, 3, 4)),
        ];
        assert_eq!(found, expected, "{text}");
    }
}

#[test]
fn versions() {
    let text = format!("{QUIET}{DENY}");
    assert_eq!(
        list(&text, &version(2, 3, 9)),
        ["medium UPD-VERSION-UPNP -", "info UPD-IPV6-NO-RULES -"]
    );
    assert_eq!(
        list(&text, &version(1, 9, 0)),
        ["high UPD-VERSION-UPNP -", "info UPD-IPV6-NO-RULES -"]
    );
    assert_eq!(
        list(&text, &version(2, 3, 10)),
        ["medium UPD-VERSION-UPNP -", "info UPD-IPV6-NO-RULES -"]
    );
    assert_eq!(
        list(&text, &version(2, 3, 11)),
        ["info UPD-IPV6-NO-RULES -"]
    );
    check_settings(
        &version(2, 1, 0),
        &[(
            "enable_natpmp=yes",
            &[
                "info UPD-PROTOCOLS-BOTH -",
                "medium UPD-VERSION-UPNP -",
                "medium UPD-VERSION-PCP -",
            ],
        )],
    );
}

#[test]
fn ipv6() {
    let text = format!("{QUIET}ipv6_disable=yes\n{DENY}");
    assert_eq!(list(&text, &setup()), ["info UPD-OPTION-BUILD 6"]);
    // An old version leaves the line out.
    assert_eq!(
        list(&text, &Setup::unknown()),
        [
            "info UPD-OPTION-BUILD 6",
            "info UPD-VERSION-UNKNOWN -",
            "info UPD-IPV6-NO-RULES -",
        ]
    );
}

#[test]
fn interfaces() {
    check_settings(
        &setup(),
        &[
            (
                "listening_ip=wan0",
                &["high UPD-SAME-INTERFACE 6 <1", "low UPD-LISTEN-SEVERAL 2"],
            ),
            (
                "listening_ip=eth1 wan0:1",
                &["high UPD-SAME-INTERFACE 6 <1", "low UPD-LISTEN-SEVERAL 2"],
            ),
            // The last outer interface counts.
            (
                "ext_ifname=br-lan",
                &["low UPD-VALUE-REPEATED 6 <1", "high UPD-SAME-INTERFACE 2 <6"],
            ),
            (
                "ext_ifname6=br-lan",
                &["info UPD-OPTION-BUILD 6", "high UPD-SAME-INTERFACE 2 <6"],
            ),
            (
                "listening_ip=192.168.1.1/24",
                &["low UPD-LISTEN-ADDRESS 6", "low UPD-LISTEN-SEVERAL 2"],
            ),
            (
                "listening_ip=192.168.1.1/0",
                &[
                    "high UPD-LISTEN-WIDE 6",
                    "low UPD-LISTEN-ADDRESS 6",
                    "low UPD-LISTEN-SEVERAL 2",
                ],
            ),
            (
                "listening_ip=1.2.3.4/24",
                &[
                    "medium UPD-LISTEN-PUBLIC 6",
                    "low UPD-LISTEN-ADDRESS 6",
                    "low UPD-LISTEN-SEVERAL 2",
                ],
            ),
            (
                "listening_ip=eth1/33",
                &["medium UPD-LISTEN-INVALID 6", "low UPD-LISTEN-SEVERAL 2"],
            ),
            // No number is 0.
            (
                "listening_ip=eth1/",
                &["high UPD-LISTEN-WIDE 6", "low UPD-LISTEN-SEVERAL 2"],
            ),
        ],
    );
    // Perhaps they are on the command line.
    let text = "clean_ruleset_interval=600\nuuid=0f3a5c1e-7b2d-4e6f-8a9b-0c1d2e3f4a5b\n";
    assert_eq!(
        list(&format!("{text}{DENY}"), &setup()),
        [
            "info UPD-IPV6-NO-RULES -",
            "info UPD-INTERFACE-MISSING -",
            "info UPD-INTERFACE-MISSING -",
        ]
    );
}

#[test]
fn outer_address() {
    check_settings(
        &setup(),
        &[
            ("ext_ip=1.2.3.4", &[]),
            ("ext_ip=192.168.0.2", &["medium UPD-EXT-IP-PRIVATE 6"]),
            (
                "ext_ip=192.168.0.2\next_allow_private_ipv4=yes",
                &["info UPD-PRIVATE-OUTER 7"],
            ),
            ("ext_ip=router", &["medium UPD-EXT-IP-INVALID 6"]),
            ("ext_ip=1.2.3.04", &["medium UPD-EXT-IP-INVALID 6"]),
            (
                "ext_perform_stun=yes",
                &["info UPD-STUN 6", "medium UPD-STUN-HOST-MISSING 6"],
            ),
            (
                "ext_perform_stun=allow-filtered\next_stun_host=stun.example",
                &["info UPD-STUN 6"],
            ),
            (
                "ext_perform_stun=yes\next_stun_host=stun.example\next_ip=1.2.3.4",
                &["info UPD-STUN 6", "medium UPD-EXT-IP-STUN 6 <8"],
            ),
        ],
    );
}

#[test]
fn leases() {
    check_settings(
        &setup(),
        &[
            (
                "min_lifetime=600\nmax_lifetime=300",
                &["medium UPD-LIFETIME-ORDER 6 <7"],
            ),
            ("max_lifetime=60", &["medium UPD-LIFETIME-ORDER 6"]),
            ("min_lifetime=300\nmax_lifetime=600", &[]),
            // A negative number becomes a huge one.
            (
                "min_lifetime=-1",
                &["low UPD-VALUE-INVALID 6", "medium UPD-LIFETIME-ORDER 6"],
            ),
            ("max_lifetime=-1", &["low UPD-VALUE-INVALID 6"]),
            // The last line counts here.
            (
                "clean_ruleset_interval=0",
                &["low UPD-VALUE-REPEATED 6 <4", "low UPD-CLEAN-OFF 6"],
            ),
        ],
    );
    // 60 is raised to 120 since 2.3.5.
    let text = format!("{QUIET}min_lifetime=60\nmax_lifetime=100\n{DENY}");
    for (setup, expected) in [
        (version(2, 3, 4), false),
        (version(2, 3, 5), true),
        (Setup::unknown(), true),
    ] {
        let found = run(&text, &setup).contains(FindingKind::LifetimeOrder);
        assert_eq!(found, Some(expected));
    }
}

#[test]
fn paths() {
    check_settings(
        &setup(),
        &[
            (
                "lease_file=/tmp/leases",
                &["info UPD-OPTION-BUILD 6", "medium UPD-PATH-TEMPORARY 6"],
            ),
            (
                "lease_file=/tmp/router/leases",
                &["info UPD-OPTION-BUILD 6", "low UPD-PATH-TEMPORARY 6"],
            ),
            (
                "lease_file=/var/lib/upnp/leases",
                &["info UPD-OPTION-BUILD 6"],
            ),
            (
                "minissdpdsocket=run/minissdpd.sock",
                &["low UPD-PATH-RELATIVE 6"],
            ),
        ],
    );
}

#[test]
fn identity() {
    check_settings(
        &setup(),
        &[
            (
                "uuid=00000000-0000-0000-0000-000000000000",
                &["low UPD-VALUE-REPEATED 6 <5", "low UPD-UUID-EXAMPLE 6"],
            ),
            (
                "uuid=router",
                &["low UPD-VALUE-REPEATED 6 <5", "low UPD-UUID-FORM 6"],
            ),
            (
                "serial=SN0001\nmodel_number=2",
                &["info UPD-DEVICE-DATA 6"],
            ),
            (
                "presentation_url=http://admin:pw@192.168.1.1/",
                &["medium UPD-URL-CREDENTIALS 6", "info UPD-DEVICE-DATA 6"],
            ),
        ],
    );
}
