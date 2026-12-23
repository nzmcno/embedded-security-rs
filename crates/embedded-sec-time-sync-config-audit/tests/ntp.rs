//! `ntp.conf` of ntpd and NTPsec.

mod common;

use common::{check, check_alone, list, NTP, NTP_FINDING, NTP_SOURCES};
use embedded_sec_time_sync_config_audit::{Clock, Policy, Program, Version};

const fn ntpd() -> Policy {
    Policy::new(Program::Ntpd)
        .with_version(Version::new(4, 2, 8))
        .with_clock(Clock::BatteryBacked)
}

const fn ntpsec() -> Policy {
    Policy::new(Program::Ntpsec)
        .with_version(Version::new(1, 2, 5))
        .with_clock(Clock::BatteryBacked)
}

#[test]
fn the_base_serves_everybody_with_a_rate_limit() {
    assert_eq!(list(&[NTP], ntpd()), [NTP_FINDING]);
}

#[test]
fn sources() {
    check(
        NTP,
        ntpd(),
        &[
            ("server e.example\n", &["medium TSC-PARTLY-AUTH 1:1"]),
            ("server e.example key 9\n", &["medium TSC-KEY-UNUSABLE 1:1"]),
            ("trustedkey (5 ... 9)\nserver e.example key 9\n", &[]),
            (
                "server e.example key 70000\n",
                &[
                    "medium TSC-VALUE-MALFORMED 1:1",
                    "medium TSC-PARTLY-AUTH 1:1",
                ],
            ),
            (
                "pool p.example key 1\nrestrict source noquery nomodify notrap\n",
                &["medium TSC-NO-EFFECT 1:1", "medium TSC-PARTLY-AUTH 1:1"],
            ),
            // `nopeer` also refuses the servers of a pool.
            (
                "pool p.example\n",
                &[
                    "medium TSC-PARTLY-AUTH 1:1",
                    "medium TSC-SOURCES-BLOCKED 0:8",
                ],
            ),
            (
                "peer e.example # both ways\n",
                &["medium TSC-PEER-OPEN 1:1", "medium TSC-PARTLY-AUTH 1:1"],
            ),
            ("server e.example autokey\n", &["medium TSC-AUTOKEY 1:1"]),
            (
                "crypto randfile a pw example\n",
                &["medium TSC-SECRET-IN-TEXT 1:1", "medium TSC-AUTOKEY 1:1"],
            ),
            (
                "server e.example key 1 true\n",
                &["low TSC-SOURCE-TRUSTED 1:1"],
            ),
            (
                "server e.example key 1 nts\n",
                &["medium TSC-WORD-UNKNOWN 1:1"],
            ),
            ("server -4 e.example noselect\n", &[]),
            ("server -4\n", &["medium TSC-VALUE-MISSING 1:1"]),
            ("unpeer e.example\n", &["low TSC-NOT-JUDGED 1:1"]),
            ("tos minsane 9\n", &["medium TSC-NEVER-SELECTED 0:4"]),
            ("tos minsane 1\n", &["info TSC-ONE-IS-ENOUGH 1:1"]),
            ("tos maxdist 3\n", &["low TSC-ROOT-DISTANCE 1:1"]),
            ("tos maxdist 1.5\n", &[]),
            ("tos nonsense 5\n", &["medium TSC-VALUE-MALFORMED 1:1"]),
        ],
    );
}

#[test]
fn more_keys_than_are_compared() {
    // Keys 1 to 4 are known from the base, 5 to 16 fill the list, 17 is too much.
    let mut text = String::from("trustedkey (1 ... 17)\n");
    for key in 1..=17 {
        text += &format!("server s{key}.example key {key}\n");
    }
    assert_eq!(
        list(&[NTP, &text], ntpd()),
        ["low TSC-TOO-MANY-KEYS 1:18", NTP_FINDING]
    );
}

#[test]
fn clocks() {
    check(
        NTP,
        ntpd(),
        &[
            (
                "server 127.127.1.0\nfudge 127.127.1.0 stratum 10\n",
                &["low TSC-LOCAL-CLOCK 1:1"],
            ),
            ("tos orphan 5\n", &["low TSC-LOCAL-CLOCK 1:1"]),
            ("tos orphan 16\n", &[]),
            ("server 127.127.28.0\n", &[]),
            ("server 127.127.28.2\n", &["medium TSC-SHARED-MEMORY 1:1"]),
            ("server 127.127.28.2 minpoll 4 mode 1\n", &[]),
            // A clock that is not selected does not serve its own time.
            ("server 127.127.1.0 noselect\n", &[]),
            (
                "server 127.127.28.0 perfer\n",
                &["medium TSC-WORD-UNKNOWN 1:1"],
            ),
            (
                "server 127.127.28.0 minpoll\n",
                &["medium TSC-VALUE-MISSING 1:1"],
            ),
        ],
    );
}

#[test]
fn sources_that_come_by_themselves() {
    check(
        NTP,
        ntpd(),
        &[
            (
                "broadcastclient\n",
                &["medium TSC-BROADCAST-CLIENT 1:1"],
            ),
            ("enable bclient\n", &["medium TSC-BROADCAST-CLIENT 1:1"]),
            (
                "multicastclient 224.0.1.1\n",
                &["medium TSC-BROADCAST-CLIENT 1:1"],
            ),
            (
                "manycastclient 192.0.2.9\n",
                &["medium TSC-BROADCAST-CLIENT 1:1"],
            ),
            ("manycastclient 192.0.2.9 key 1\n", &[]),
            ("broadcast 192.0.2.255\n", &["low TSC-BROADCAST-SERVER 1:1"]),
            ("disable auth\n", &["high TSC-AUTH-OFF 1:1"]),
            ("enable auth\n", &[]),
        ],
    );
    check(
        NTP,
        ntpd().with_firewall(),
        &[("disable auth\n", &["low TSC-AUTH-OFF 1:1"])],
    );
}

#[test]
fn restrictions() {
    let all_open: &[&str] = &[
        "medium TSC-SERVER-OPEN -",
        "high TSC-QUERY-OPEN -",
        "low TSC-MODIFY-OPEN -",
        "low TSC-ASSOCIATIONS -",
    ];
    let open_and_half_blocked: &[&str] = &[
        "medium TSC-SERVER-OPEN -",
        "high TSC-QUERY-OPEN -",
        "low TSC-MODIFY-OPEN -",
        "low TSC-ASSOCIATIONS -",
        "low TSC-SOURCES-BLOCKED 1:1",
    ];
    check(
        NTP_SOURCES,
        ntpd(),
        &[
            ("driftfile /var/lib/ntp/drift\n", all_open),
            (
                "restrict default nomodify notrap nopeer noquery\n",
                &["medium TSC-SERVER-OPEN 1:1"],
            ),
            (
                "restrict default limited nomodify notrap nopeer\n",
                &["low TSC-SERVER-OPEN 1:1", "high TSC-QUERY-OPEN 1:1"],
            ),
            // IPv6 stays open, and only sources with IPv4 are blocked.
            ("restrict -4 default ignore\n", open_and_half_blocked),
            (
                "restrict 0.0.0.0 mask 0.0.0.0 ignore\n",
                open_and_half_blocked,
            ),
            (
                "restrict default ignore\n",
                &["medium TSC-SOURCES-BLOCKED 1:1"],
            ),
            (
                "restrict 0.0.0.0 mask 0.0.0.0 ignore\nrestrict :: mask :: ignore\n",
                &["medium TSC-SOURCES-BLOCKED 1:1"],
            ),
            (
                "restrict default ignore\nrestrict source nomodify noquery\n",
                &[],
            ),
            (
                "restrict default ignore\nrestrict 192.0.2.0 mask 255.255.255.0\n",
                &["info TSC-QUERY-NETWORK 1:2"],
            ),
            (
                "restrict default ignore\nrestrict 192.0.2.0 mask 255.255.255.0 noquery\n",
                &[],
            ),
            // Which of the two counts is not documented.
            (
                "restrict default ignore\nrestrict default noquery\n",
                &["medium TSC-SERVER-OPEN 1:2", "low TSC-ASSOCIATIONS 1:2"],
            ),
            // Half of all addresses.
            (
                "restrict default ignore\nrestrict 128.0.0.0 mask 128.0.0.0 noquery limited\n",
                &["low TSC-SERVER-OPEN 1:2", "low TSC-ASSOCIATIONS 1:2"],
            ),
            // Holds only for packets from port 123, as the answers of the sources are.
            (
                "restrict default ignore ntpport\n",
                &[
                    "medium TSC-SERVER-OPEN -",
                    "high TSC-QUERY-OPEN -",
                    "low TSC-MODIFY-OPEN -",
                    "low TSC-ASSOCIATIONS -",
                    "medium TSC-SOURCES-BLOCKED 1:1",
                ],
            ),
            (
                "restrict default ignore\nrestrict default noquery nopeer ntpport\n",
                &["medium TSC-SERVER-OPEN 1:2"],
            ),
            (
                "restrict default limited nopeer notrap\ncontrolkey 1\n",
                &[
                    "low TSC-SERVER-OPEN 1:1",
                    "high TSC-QUERY-OPEN 1:1",
                    "medium TSC-MODIFY-OPEN 1:1",
                ],
            ),
        ],
    );
    check(
        NTP,
        ntpd(),
        &[
            (
                "restrict 192.0.2.1 noquery mssntp\n",
                &["low TSC-MS-SNTP 1:1"],
            ),
            (
                "restrict 192.0.2.1 noquery nonsense\n",
                &["medium TSC-WORD-UNKNOWN 1:1"],
            ),
            (
                "restrict 192.0.2.0 mask 255.0.255.0 noquery\n",
                &["medium TSC-VALUE-MALFORMED 1:1"],
            ),
            (
                "restrict 192.0.2.0/24 noquery\n",
                &["medium TSC-VALUE-MALFORMED 1:1"],
            ),
            ("delrestrict default\n", &["low TSC-NOT-JUDGED 1:1"]),
        ],
    );
}

#[test]
fn restrictions_that_block_the_sources() {
    check(
        NTP,
        ntpd(),
        &[
            // `ignore` also holds in the line for the sources.
            (
                "restrict source ignore\n",
                &["medium TSC-SOURCES-BLOCKED 1:1"],
            ),
            (
                "restrict source noserve noquery\n",
                &["medium TSC-SOURCES-BLOCKED 1:1"],
            ),
            // Sources with a key pass, others do not.
            ("restrict source notrust noquery\n", &[]),
            (
                "restrict source notrust noquery\nserver e.example\n",
                &[
                    "medium TSC-PARTLY-AUTH 1:2",
                    "medium TSC-SOURCES-BLOCKED 1:1",
                ],
            ),
            (
                "restrict source nomodify\n",
                &["info TSC-QUERY-NETWORK 1:1"],
            ),
            // The servers of a pool need a line without `nopeer`.
            (
                "pool p.example\nrestrict source nopeer noquery\n",
                &[
                    "medium TSC-PARTLY-AUTH 1:1",
                    "medium TSC-SOURCES-BLOCKED 0:8",
                ],
            ),
        ],
    );
    check(
        NTP_SOURCES,
        ntpd(),
        &[
            ("restrict default notrust noquery nopeer notrap\n", &[]),
            (
                "restrict default notrust noquery nopeer notrap\nserver e.example\n",
                &[
                    "medium TSC-PARTLY-AUTH 1:2",
                    "medium TSC-SOURCES-BLOCKED 1:1",
                ],
            ),
        ],
    );
}

#[test]
fn old_control_protocol() {
    check(
        NTP,
        ntpd(),
        &[("enable mode7\n", &["medium TSC-MODE7 1:1"])],
    );
    check(
        NTP_SOURCES,
        ntpd(),
        &[(
            "enable mode7\n",
            &[
                "medium TSC-SERVER-OPEN -",
                "high TSC-QUERY-OPEN -",
                "low TSC-MODIFY-OPEN -",
                "low TSC-ASSOCIATIONS -",
                "high TSC-MODE7 1:1",
            ],
        )],
    );
    check(
        NTP_SOURCES,
        ntpd().with_firewall(),
        &[(
            "enable mode7\n",
            &[
                "low TSC-SERVER-OPEN -",
                "low TSC-QUERY-OPEN -",
                "low TSC-MODIFY-OPEN -",
                "low TSC-ASSOCIATIONS -",
                "medium TSC-MODE7 1:1",
            ],
        )],
    );
}

#[test]
fn steps() {
    let without = ntpd().with_clock(Clock::NoBattery);
    for (text, policy, expected) in [
        ("tinker panic 0\n", ntpd(), &["low TSC-STEP-ANYTIME 1:1"][..]),
        ("tinker panic 86400\n", ntpd(), &[]),
        // More than a day is no limit.
        (
            "tinker panic 100000000\n",
            ntpd(),
            &["low TSC-STEP-ANYTIME 1:1"],
        ),
        ("tinker step 0\n", ntpd(), &[]),
        ("tinker step 0.5\n", without, &["low TSC-GIVES-UP -"]),
        (
            "tinker step 0.5\n",
            without.with_large_first_step(false),
            &["medium TSC-GIVES-UP -"],
        ),
        (
            "tinker step 0\n",
            without.with_large_first_step(true),
            &["info TSC-STEP-FIRST -", "medium TSC-NO-STEP 1:1"],
        ),
        (
            "tinker stepfwd 0 stepback 0\n",
            without.with_large_first_step(true),
            &["info TSC-STEP-FIRST -", "medium TSC-NO-STEP 1:1"],
        ),
        (
            "tinker stepfwd 0\n",
            without.with_large_first_step(true),
            &["info TSC-STEP-FIRST -"],
        ),
        ("disable ntp\n", ntpd(), &["low TSC-CLOCK-NOT-SET 1:1"]),
    ] {
        let mut findings = list(&[NTP, text], policy);
        findings.retain(|finding| finding != NTP_FINDING);
        assert_eq!(findings, expected, "{text}");
    }
    let open = "server e.example\ntinker panic 0\n";
    let findings = list(&[NTP, open], ntpd());
    assert!(findings.contains(&String::from("medium TSC-STEP-ANYTIME 1:2")));
}

#[test]
fn files_and_names() {
    check(
        NTP,
        ntpd(),
        &[
            ("includefile /etc/ntp.d/a\n", &["high TSC-INCLUDE 1:1"]),
            (
                "includefile \"/tmp/a\"\n",
                &["high TSC-INCLUDE 1:1", "high TSC-FILE-REPLACEABLE 1:1"],
            ),
            (
                "driftfile /tmp/drift\n",
                &["medium TSC-FILE-REPLACEABLE 1:1"],
            ),
            (
                "saveconfigdir /var/lib/ntp\n",
                &["low TSC-SAVECONFIG 1:1"],
            ),
            ("nts enable\n", &["medium TSC-OPTION-FOREIGN 1:1"]),
            ("SERVER e.example\n", &["medium TSC-OPTION-UNKNOWN 1:1"]),
            ("enable stats\n", &[]),
            ("logconfig =syncstatus +sysevents\n", &[]),
            ("logconfig=syncstatus +sysevents\n", &[]),
            ("enable nonsense\n", &["medium TSC-WORD-UNKNOWN 1:1"]),
            (
                "leapfile /etc/a\nleapfile /etc/b\n",
                &["medium TSC-OPTION-REPEATED 1:2"],
            ),
        ],
    );
}

#[test]
fn defaults_of_ntpsec() {
    let few = "low TSC-FEW-SOURCES 0:1";
    let text = "server a.example nts\n";
    // Queries are refused and the rate is limited without any line.
    assert_eq!(list(&[text], ntpsec()), [few, "low TSC-SERVER-OPEN -"]);
    let open = [
        "medium TSC-SERVER-OPEN -",
        "high TSC-QUERY-OPEN -",
        "low TSC-MODIFY-OPEN -",
    ];
    let any_version = Policy::new(Program::Ntpsec).with_clock(Clock::BatteryBacked);
    let findings = list(&[text], any_version);
    assert_eq!(findings[..2], ["info TSC-OPTION-VERSION 0:1", few]);
    assert_eq!(findings[2..], open);
    let findings = list(&[text, "unrestrict default noquery limited\n"], ntpsec());
    assert_eq!(findings[..1], [few]);
    assert_eq!(findings[1..], open);
}

#[test]
fn nts_of_ntpsec() {
    let sources = "server a.example nts\nserver b.example nts\nserver c.example nts\n\
                   server d.example nts\ntos minsane 2\n\
                   restrict default ignore\nrestrict source noquery\n";
    check(
        sources,
        ntpsec(),
        &[
            ("nts key /etc/ntp/key.pem cert /etc/ntp/cert.pem enable\n", &[]),
            (
                "server e.example nts noval\n",
                &["medium TSC-CERT-UNCHECKED 1:1"],
            ),
            (
                "nts tlsciphersuites NULL\n",
                &["medium TSC-CERT-UNCHECKED 1:1"],
            ),
            ("nts mintls TLS1.2\n", &["low TSC-TLS-OLD 1:1"]),
            ("nts mintls TLS1.3\n", &[]),
            (
                "nts ca /tmp/ca.pem\n",
                &["high TSC-FILE-REPLACEABLE 1:1"],
            ),
            ("nts key\n", &["medium TSC-VALUE-MISSING 1:1"]),
            ("nts nonsense\n", &["medium TSC-WORD-UNKNOWN 1:1"]),
            // The same as `server` here.
            ("peer e.example\n", &["medium TSC-PARTLY-AUTH 1:1"]),
            (
                "refclock shm unit 2 refid GPS\n",
                &["medium TSC-SHARED-MEMORY 1:1"],
            ),
            ("refclock shm unit 0 refid GPS\n", &[]),
            ("refclock local noselect\n", &[]),
            (
                "refclock nmea unit 0 speed 9600\n",
                &["medium TSC-WORD-UNKNOWN 1:1"],
            ),
            ("disable auth\n", &["medium TSC-AUTH-OFF 1:1"]),
            ("broadcastclient\n", &["medium TSC-OPTION-FOREIGN 1:1"]),
            // Flags of the same address add up.
            ("restrict default noquery\n", &[]),
            // The half that it names is open for time.
            (
                "restrict 0.0.0.0/1 noquery\n",
                &["medium TSC-SERVER-OPEN 1:1"],
            ),
        ],
    );
}

#[test]
fn nothing_set() {
    check_alone(
        ntpd(),
        &[(
            "# nothing\n",
            &[
                "low TSC-FILE-EMPTY 0:1",
                "medium TSC-NO-SOURCE -",
                "medium TSC-SERVER-OPEN -",
                "high TSC-QUERY-OPEN -",
                "low TSC-MODIFY-OPEN -",
                "low TSC-ASSOCIATIONS -",
            ],
        )],
    );
}
