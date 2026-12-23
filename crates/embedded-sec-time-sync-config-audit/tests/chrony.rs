//! `chrony.conf`.

mod common;

use common::{check, check_alone, chrony, list, CHRONY};
use embedded_sec_time_sync_config_audit::{Clock, Policy, Program, Version};

#[test]
fn the_base_has_no_finding() {
    assert!(list(&[CHRONY], chrony()).is_empty());
    // Without a version, `nts` is not known to work.
    let any_version = Policy::new(Program::Chrony);
    assert_eq!(list(&[CHRONY], any_version), ["info TSC-OPTION-VERSION 0:1"]);
}

#[test]
fn nothing_set() {
    check_alone(
        chrony(),
        &[
            (
                "",
                &[
                    "low TSC-FILE-EMPTY 0:1",
                    "medium TSC-NO-SOURCE -",
                    "low TSC-NO-STEP -",
                    "info TSC-NO-LIMIT -",
                    "info TSC-USER-NOT-SET -",
                ],
            ),
            (
                "server a.example\n",
                &[
                    "low TSC-FEW-SOURCES 0:1",
                    "medium TSC-NO-AUTH 0:1",
                    "low TSC-NO-STEP -",
                    "info TSC-NO-LIMIT -",
                    "info TSC-USER-NOT-SET -",
                ],
            ),
        ],
    );
}

#[test]
fn authentication() {
    check(
        CHRONY,
        chrony(),
        &[
            ("server e.example\n", &["low TSC-PARTLY-AUTH 1:1"]),
            (
                "server e.example\nauthselectmode REQUIRE\n",
                &["info TSC-PARTLY-AUTH 1:1"],
            ),
            (
                "server e.example\nauthselectmode prefer\n",
                &["info TSC-PARTLY-AUTH 1:1"],
            ),
            (
                "server e.example\nauthselectmode ignore\n",
                &["medium TSC-PARTLY-AUTH 1:1"],
            ),
            // The options in the line do what `mix` would do.
            (
                "server e.example\nauthselectmode ignore\nserver f.example nts trust require\n",
                &["low TSC-SOURCE-TRUSTED 1:3", "low TSC-PARTLY-AUTH 1:1"],
            ),
            (
                "authselectmode sometimes\n",
                &["medium TSC-VALUE-MALFORMED 1:1"],
            ),
            ("server e.example key 5\n", &["medium TSC-KEY-UNUSABLE 1:1"]),
            (
                "server e.example key 5\nkeyfile /etc/chrony.keys\n",
                &[],
            ),
            (
                "server e.example key 0\n",
                &["medium TSC-VALUE-MALFORMED 1:1", "low TSC-PARTLY-AUTH 1:1"],
            ),
            (
                "peer e.example\n",
                &["medium TSC-PEER-OPEN 1:1", "low TSC-PARTLY-AUTH 1:1"],
            ),
            (
                "peer e.example nts\n",
                &[
                    "medium TSC-NO-EFFECT 1:1",
                    "medium TSC-PEER-OPEN 1:1",
                    "low TSC-PARTLY-AUTH 1:1",
                ],
            ),
            (
                "server e.example nts trust\n",
                &["low TSC-SOURCE-TRUSTED 1:1"],
            ),
            (
                "server e.example trust\n",
                &["medium TSC-SOURCE-TRUSTED 1:1", "low TSC-PARTLY-AUTH 1:1"],
            ),
            ("server e.example trust noselect\n", &[]),
            (
                "server e.example nts # comment\n",
                &["medium TSC-WORD-UNKNOWN 1:1"],
            ),
            (
                "server e.example nts minpoll\n",
                &["medium TSC-VALUE-MISSING 1:1"],
            ),
        ],
    );
}

#[test]
fn older_versions() {
    let text = "keyfile /etc/chrony.keys\nserver a.example key 1\nserver b.example\nuser chrony\n";
    let severity = |policy: Policy| {
        let findings = list(&[text], policy.with_clock(Clock::BatteryBacked));
        assert_eq!(
            [&findings[0], &findings[2]],
            ["low TSC-FEW-SOURCES 0:2", "info TSC-NO-LIMIT -"]
        );
        assert_eq!(findings.len(), 3);
        findings[1].clone()
    };
    let policy = Policy::new(Program::Chrony);
    let checked = policy.with_version(Version::new(4, 0, 0));
    assert_eq!(severity(checked), "low TSC-PARTLY-AUTH 0:3");
    let ignored = policy.with_version(Version::new(3, 5, 1));
    assert_eq!(severity(ignored), "medium TSC-PARTLY-AUTH 0:3");
    // Unknown is judged like the worst.
    assert_eq!(severity(policy), "medium TSC-PARTLY-AUTH 0:3");

    // `nts` does not protect if the version does not have it.
    assert_eq!(
        list(&["server a.example nts\nuser chrony\n"], ignored),
        [
            "medium TSC-OPTION-VERSION 0:1",
            "low TSC-FEW-SOURCES 0:1",
            "medium TSC-NO-AUTH 0:1",
            "low TSC-NO-STEP -",
            "info TSC-NO-LIMIT -",
        ]
    );
}

#[test]
fn number_of_sources() {
    let rest = "maxchange 100 1 1\nmakestep 1 1\nuser chrony\n";
    for (sources, expected) in [
        (
            "pool a.example\n",
            &["info TSC-ONE-IS-ENOUGH -", "medium TSC-NO-AUTH 0:1"][..],
        ),
        (
            "pool a.example maxsources 2\n",
            &["low TSC-FEW-SOURCES 0:1", "medium TSC-NO-AUTH 0:1"],
        ),
        (
            "pool a.example\nminsources 1\n",
            &["info TSC-ONE-IS-ENOUGH 0:2", "medium TSC-NO-AUTH 0:1"],
        ),
        (
            "pool a.example\nminsources 5\n",
            &["medium TSC-NEVER-SELECTED 0:1", "medium TSC-NO-AUTH 0:1"],
        ),
        (
            "pool a.example\nauthselectmode require\n",
            &["medium TSC-NEVER-SELECTED 0:1", "medium TSC-NO-AUTH 0:1"],
        ),
        (
            "refclock PHC /dev/ptp0\n",
            &["low TSC-FEW-SOURCES 0:1"],
        ),
        // Only `pool` has this option.
        (
            "server a.example maxsources 4\n",
            &[
                "medium TSC-NO-EFFECT 0:1",
                "low TSC-FEW-SOURCES 0:1",
                "medium TSC-NO-AUTH 0:1",
            ],
        ),
        // These give pulses or steady the clock and do not tell the time.
        ("refclock PPS /dev/pps0\n", &["medium TSC-NO-SOURCE -"]),
        ("refclock PHC /dev/ptp0:extpps\n", &["medium TSC-NO-SOURCE -"]),
        ("refclock PHC /dev/ptp0 pps\n", &["medium TSC-NO-SOURCE -"]),
        ("refclock PHC /dev/ptp0 local\n", &["medium TSC-NO-SOURCE -"]),
        // Here, the word is a value.
        (
            "refclock PHC /dev/ptp0 refid pps\n",
            &["low TSC-FEW-SOURCES 0:1"],
        ),
        ("server a.example noselect\n", &["medium TSC-NO-SOURCE -"]),
    ] {
        let text = format!("{sources}{rest}");
        assert_eq!(list(&[&text], chrony()), expected, "{sources}");
    }
}

#[test]
fn clocks_and_limits() {
    check(
        CHRONY,
        chrony(),
        &[
            (
                "refclock SHM 0 refid GPS\n",
                &["low TSC-SHARED-MEMORY 1:1"],
            ),
            (
                "refclock SHM 1:perm=0644\n",
                &["low TSC-SHARED-MEMORY 1:1"],
            ),
            (
                "refclock SHM 1:perm=0666\n",
                &["medium TSC-SHARED-MEMORY 1:1"],
            ),
            (
                "refclock SOCK /tmp/gps.sock:delay=1\n",
                &["high TSC-FILE-REPLACEABLE 1:1"],
            ),
            (
                "refclock PHC /dev/ptp0 unknown\n",
                &["medium TSC-WORD-UNKNOWN 1:1"],
            ),
            (
                "refclock PHC /dev/ptp0 poll\n",
                &["medium TSC-VALUE-MISSING 1:1"],
            ),
            (
                "refclock OTHER /dev/other\n",
                &["medium TSC-VALUE-MALFORMED 1:1"],
            ),
            ("maxdistance 16\n", &["low TSC-ROOT-DISTANCE 1:1"]),
            ("maxdistance 3.0\n", &[]),
            ("maxdistance far\n", &["medium TSC-VALUE-MALFORMED 1:1"]),
            ("acquisitionport 123\n", &["low TSC-FIXED-PORT 1:1"]),
            ("acquisitionport 0\n", &[]),
        ],
    );
}

#[test]
fn certificates() {
    check(
        CHRONY,
        chrony(),
        &[
            ("nosystemcert\n", &["medium TSC-CERT-NO-ROOTS 1:1"]),
            (
                "ntstrustedcerts /etc/pki/time.pem\n",
                &["info TSC-CERT-ADDED 1:1"],
            ),
            // No source uses set 1.
            (
                "ntstrustedcerts 1 /tmp/time.pem\n",
                &["high TSC-FILE-REPLACEABLE 1:1"],
            ),
            (
                "nosystemcert\nntstrustedcerts 1 /etc/pki/time.pem\n",
                &["medium TSC-CERT-NO-ROOTS 1:1"],
            ),
            (
                "ntstrustedcerts one /etc/pki/time.pem\n",
                &["medium TSC-VALUE-MALFORMED 1:1"],
            ),
            // Sets other than 0 start empty.
            (
                "server e.example nts certset 1\n",
                &["medium TSC-CERT-NO-ROOTS 1:1"],
            ),
            (
                "server e.example nts certset 1\nntstrustedcerts 1 /etc/pki/time.pem\n",
                &[],
            ),
            (
                "server e.example nts certset one\n",
                &["medium TSC-VALUE-MALFORMED 1:1"],
            ),
            ("nocerttimecheck 1\n", &["medium TSC-CERT-TIME 1:1"]),
            ("nocerttimecheck 0\n", &[]),
            // A short list of certificates limits the damage.
            (
                "nosystemcert\nntstrustedcerts /etc/pki/time.pem\nnocerttimecheck 1\n",
                &["low TSC-CERT-TIME 1:3"],
            ),
            ("nosystemcert\nntstrustedcerts /etc/pki/time.pem\n", &[]),
        ],
    );
}

#[test]
fn steps() {
    let sources = "server a.example\nuser chrony\n";
    let start = ["low TSC-FEW-SOURCES 0:1", "medium TSC-NO-AUTH 0:1"];
    let policy = chrony();
    let without = policy.with_clock(Clock::NoBattery);
    let with = policy.with_clock(Clock::BatteryBacked);
    for (text, policy, expected) in [
        (
            "makestep 1 -1\n",
            policy,
            &["medium TSC-STEP-ANYTIME 1:1", "info TSC-NO-LIMIT -"][..],
        ),
        (
            "makestep 1 -1\nmaxchange 100 1 1\n",
            policy,
            &["low TSC-STEP-ANYTIME 1:1"],
        ),
        (
            "maxchange 100 0 1\n",
            policy,
            &["low TSC-NO-STEP -", "low TSC-GIVES-UP 1:1"],
        ),
        (
            "maxchange 100 0 1\n",
            without,
            &["medium TSC-NO-STEP -", "medium TSC-GIVES-UP 1:1"],
        ),
        ("maxchange 100 0 1\n", with, &[]),
        (
            "makestep 1 0\nmaxchange 100 1 1\n",
            without,
            &["medium TSC-NO-STEP 1:1"],
        ),
        (
            "initstepslew 30 a.example\nmaxchange 100 1 1\n",
            without,
            &["medium TSC-START-OPEN 1:1"],
        ),
        // Without a server, it measures nothing.
        (
            "initstepslew 30\nmaxchange 100 1 1\n",
            without,
            &["medium TSC-NO-STEP -"],
        ),
        // More than a day, or after more than 100 updates, is no limit.
        (
            "makestep 1 -1\nmaxchange 100000000 1 1\n",
            policy,
            &["medium TSC-STEP-ANYTIME 1:1", "info TSC-NO-LIMIT 1:2"],
        ),
        (
            "makestep 1 -1\nmaxchange 100 1000000 1\n",
            policy,
            &["medium TSC-STEP-ANYTIME 1:1", "info TSC-NO-LIMIT 1:2"],
        ),
    ] {
        let findings = list(&[sources, text], policy);
        assert_eq!(findings[..2], start, "{text}");
        assert_eq!(findings[2..], *expected, "{text}");
    }
    // With authentication everywhere, nobody on the way decides about the step.
    check(
        CHRONY,
        policy,
        &[(
            "makestep 1 -1\n",
            &["low TSC-OPTION-REPEATED 1:1", "low TSC-STEP-ANYTIME 1:1"],
        )],
    );
}

#[test]
fn time_service() {
    check(
        CHRONY,
        chrony(),
        &[
            ("allow\n", &["medium TSC-SERVER-OPEN 1:1"]),
            ("allow all\n", &["medium TSC-SERVER-OPEN 1:1"]),
            (
                "allow 0/1\nallow 128/1\n",
                &["medium TSC-SERVER-OPEN 1:1"],
            ),
            ("allow ::/0\nratelimit\n", &["low TSC-SERVER-OPEN 1:1"]),
            ("allow\nport 0\n", &[]),
            ("allow\ndeny all\n", &[]),
            ("deny all\nallow\n", &["medium TSC-SERVER-OPEN 1:2"]),
            ("allow 192.0.2.0/24\n", &["info TSC-SERVER 1:1"]),
            (
                "allow 192.0.2.0/33\n",
                &["medium TSC-VALUE-MALFORMED 1:1", "info TSC-SERVER 1:1"],
            ),
            ("local stratum 10\n", &["info TSC-LOCAL-CLOCK 1:1"]),
            (
                "allow 192.0.2\nlocal\n",
                &["info TSC-SERVER 1:1", "low TSC-LOCAL-CLOCK 1:2"],
            ),
            (
                "broadcast 60 192.0.2.255\n",
                &["low TSC-BROADCAST-SERVER 1:1"],
            ),
            (
                "ntpsigndsocket /var/lib/samba/ntp_signd\n",
                &["low TSC-MS-SNTP 1:1"],
            ),
        ],
    );
}

#[test]
fn monitoring() {
    check(
        CHRONY,
        chrony(),
        &[
            ("cmdallow\n", &["low TSC-MONITORING-HALF 1:1"]),
            (
                "bindcmdaddress 0.0.0.0\n",
                &["low TSC-MONITORING-HALF 1:1"],
            ),
            (
                "cmdallow\nbindcmdaddress 0.0.0.0\n",
                &["medium TSC-MONITORING-OPEN 1:2"],
            ),
            (
                "bindcmdaddress 0.0.0.0\ncmdallow 192.0.2.7\nopencommands clients\n",
                &[
                    "low TSC-MONITORING-OPEN 1:1",
                    "low TSC-MORE-COMMANDS 1:3",
                ],
            ),
            // Open for IPv4 only, listening for IPv6 only.
            (
                "bindcmdaddress ::\ncmdallow 0/0\n",
                &["low TSC-MONITORING-OPEN 1:1"],
            ),
            ("bindcmdaddress 0.0.0.0\ncmdallow\ncmdport 0\n", &[]),
            ("bindcmdaddress 127.0.0.1\nbindcmdaddress ::1\n", &[]),
            // The last one counts.
            (
                "bindcmdaddress 0.0.0.0\nbindcmdaddress 127.0.0.1\n",
                &[],
            ),
            ("bindcmdaddress /run/chrony/chronyd.sock\n", &[]),
            (
                "bindcmdaddress /tmp/chronyd.sock\n",
                &["high TSC-FILE-REPLACEABLE 1:1"],
            ),
            (
                "bindcmdaddress eth0\n",
                &["medium TSC-VALUE-MALFORMED 1:1"],
            ),
        ],
    );
    check(
        CHRONY,
        chrony().with_firewall(),
        &[(
            "allow\nbindcmdaddress 0.0.0.0\ncmdallow\n",
            &["low TSC-SERVER-OPEN 1:1", "low TSC-MONITORING-OPEN 1:2"],
        )],
    );
}

#[test]
fn files_and_rights() {
    check(
        CHRONY,
        chrony(),
        &[
            (
                "user root\n",
                &["low TSC-OPTION-REPEATED 1:1", "medium TSC-RUNS-AS-ROOT 1:1"],
            ),
            (
                "mailonchange admin@a.example 0.5\n",
                &["info TSC-PROGRAM 1:1"],
            ),
            ("include /etc/chrony.d/*.conf\n", &["high TSC-INCLUDE 1:1"]),
            (
                "confdir /etc/a /tmp/b\nsourcedir /run/c\n",
                &[
                    "high TSC-FILE-REPLACEABLE 1:1",
                    "high TSC-INCLUDE 1:1",
                    "high TSC-INCLUDE 1:2",
                ],
            ),
            (
                "driftfile /var/tmp/drift\n",
                &["medium TSC-FILE-REPLACEABLE 1:1"],
            ),
            (
                "keyfile /etc/../tmp/keys\n",
                &["high TSC-FILE-REPLACEABLE 1:1"],
            ),
        ],
    );
    check(
        CHRONY,
        chrony().with_all_files(),
        &[("include /etc/chrony.d/a\n", &["info TSC-INCLUDE 1:1"])],
    );
}
