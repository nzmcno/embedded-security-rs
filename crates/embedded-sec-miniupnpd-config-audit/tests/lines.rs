//! Names, values and lines that the program reads in another way than a person.

mod common;

use common::{check_settings, list, setup, version, DENY, QUIET};
use embedded_sec_miniupnpd_config_audit::{Firewall, Setup};

#[test]
fn names_and_values() {
    check_settings(
        &setup(),
        &[
            ("Secure_Mode=yes", &["medium UPD-OPTION-UNKNOWN 6"]),
            ("secure-mode = yes", &["medium UPD-OPTION-UNKNOWN 6"]),
            ("=yes", &["medium UPD-OPTION-UNKNOWN 6"]),
            ("secure_mode", &["medium UPD-LINE-INVALID 6"]),
            ("  secure_mode \t =  yes  ", &[]),
            ("http_port=70000", &["low UPD-VALUE-INVALID 6"]),
            ("log_level=all", &["medium UPD-VALUE-INVALID 6"]),
            // The comment is a part of the value. Only the number counts.
            (
                "clean_ruleset_interval=600 # ten minutes",
                &["low UPD-VALUE-INVALID 6", "low UPD-VALUE-REPEATED 6 <4"],
            ),
        ],
    );
    check_settings(
        &version(2, 3, 12),
        &[("log_level=info", &["medium UPD-OPTION-NEW 6"])],
    );
}

#[test]
fn firewalls() {
    let cases: [(Setup<'_>, &[&str]); 3] = [
        (setup(), &["info UPD-OPTION-BUILD 6"]),
        (
            setup().with_firewall(Firewall::Netfilter),
            &["medium UPD-OPTION-FIREWALL 6"],
        ),
        (setup().with_firewall(Firewall::Pf), &[]),
    ];
    for (setup, expected) in cases {
        check_settings(&setup, &[("anchor=upnp", expected)]);
    }
    let setup = setup().with_firewall(Firewall::Pf);
    check_settings(&setup, &[("quickrules=yes", &["info UPD-OPTION-BUILD 6"])]);
}

#[test]
fn characters() {
    check_settings(
        &setup(),
        &[
            ("# \u{202E}", &["medium UPD-CHARACTER 6"]),
            ("# a\rsecure_mode=yes", &["medium UPD-CHARACTER 6"]),
            // The program reads nothing behind a zero byte.
            ("#\0\nport=5\0x", &["medium UPD-CHARACTER 6"]),
        ],
    );
    assert_eq!(
        list(&format!("\u{FEFF}{QUIET}{DENY}"), &setup()),
        [
            "medium UPD-CHARACTER 1",
            "medium UPD-OPTION-UNKNOWN 1",
            "info UPD-IPV6-NO-RULES -",
            "info UPD-INTERFACE-MISSING -",
        ]
    );
    assert_eq!(list("p\0o\0r\0t\0", &setup()), ["high UPD-UTF16 -"]);
}

#[test]
fn long_line() {
    // The program reads the rest of the comment as a setting.
    let text = format!("{}secure_mode=no", "#".repeat(1023));
    check_settings(
        &setup(),
        &[(
            text.as_str(),
            &[
                "medium UPD-LINE-LONG 6",
                "low UPD-VALUE-REPEATED 6 <3",
                "medium UPD-SECURE-MODE-OFF 6",
            ],
        )],
    );
}

#[test]
fn line_ends() {
    let text = format!("{QUIET}{DENY}");
    let expected = ["info UPD-IPV6-NO-RULES -"];
    assert_eq!(list(&text, &setup()), expected);
    assert_eq!(list(&text.replace('\n', "\r\n"), &setup()), expected);
    assert_eq!(list(text.trim_end(), &setup()), expected);
    // The blank belongs to the value if no line break follows.
    let text = format!(
        "{DENY}ext_ifname=wan0\nlistening_ip=br-lan\nclean_ruleset_interval=600\n\
         uuid=0f3a5c1e-7b2d-4e6f-8a9b-0c1d2e3f4a5b\nsecure_mode=yes "
    );
    assert_eq!(
        list(&text, &version(2, 3, 3)),
        [
            "low UPD-VALUE-INVALID 6",
            "medium UPD-VERSION-UPNP -",
            "medium UPD-SECURE-MODE-OFF -",
            "info UPD-IPV6-NO-RULES -",
        ]
    );
}
