//! Properties over arbitrary input.

mod common;

use common::{chrony, list, CHRONY};
use embedded_sec_time_sync_config_audit::{
    audit, audit_keys, Clock, Findings, Policy, Program, Version,
};
use proptest::prelude::*;

const PROGRAMS: [Program; 5] = [
    Program::Chrony,
    Program::Ntpd,
    Program::Ntpsec,
    Program::Timesyncd,
    Program::BusyboxNtpd,
];

fn check_places(files: &[&[u8]], findings: &Findings<1024>) {
    for finding in findings.iter() {
        assert!(finding.count >= 1);
        for place in [finding.place, finding.related].into_iter().flatten() {
            let lines = files[place.file].split(|byte| *byte == b'\n').count();
            assert!((1..=lines).contains(&(place.line as usize)));
        }
    }
}

fn check_files(files: &[&[u8]]) {
    for program in PROGRAMS {
        let policy = Policy::new(program);
        for policy in [
            policy,
            policy
                .with_version(Version::new(4, 9, 0))
                .with_clock(Clock::NoBattery)
                .with_large_first_step(false)
                .with_firewall()
                .with_all_files(),
        ] {
            let all = audit::<1024>(files, &policy);
            check_places(files, &all);
            let few = audit::<2>(files, &policy);
            assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
            assert_eq!(few.highest_severity(), all.highest_severity());
            let _ = audit::<0>(files, &policy);
        }
        for text in files {
            check_places(&[*text], &audit_keys(text, &policy));
        }
    }
}

/// A line that is often valid for one of the programs.
fn line() -> impl Strategy<Value = String> {
    let name = prop::sample::select(vec![
        "server", "pool", "peer", "refclock", "allow", "deny all", "cmdallow", "bindcmdaddress",
        "makestep", "maxchange", "minsources", "authselectmode", "nocerttimecheck",
        "initstepslew", "logconfig=", "ntstrustedcerts", "user", "include", "restrict",
        "unrestrict", "restrict default", "restrict source", "trustedkey", "keys", "tos",
        "tinker", "enable", "disable", "nts", "crypto", "manycastclient",
        "[Time]", "NTP=", "FallbackNTP=", "RootDistanceMaxSec=", "PollIntervalMinSec=",
        "-p", "-l", "-k", "keyno:", "7", "#", "other",
    ]);
    let value = prop_oneof![
        prop::sample::select(vec![
            "", "0", "1 -1", "1 3", "100 0 1", "a.example", "a.example iburst nts",
            "a.example key 1", "a.example autokey", "127.127.28.2 mode 1", "SHM 0:perm=0666",
            "SOCK /tmp/a", "0/0", "128/1", "192.0.2.0 mask 255.255.255.0 noquery", "::1",
            "0.0.0.0", "ignore", "limited noquery", "(1 ... 9) 12", "(", "minsane 3",
            "panic 0", "stepback 0 stepfwd 0", "auth mode7", "mintls TLS1.2 ca /tmp/a", "pw a",
            "require", "/etc/../a", "1min 5s", "infinity", "MD5 HEX:00", "SHA1 abc", "\\",
        ])
        .prop_map(String::from),
        any::<String>(),
    ];
    prop_oneof![
        8 => (name, value).prop_map(|(name, value)| format!("{name} {value}")),
        1 => any::<String>(),
    ]
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        first in prop::collection::vec(any::<u8>(), 0..400),
        second in prop::collection::vec(any::<u8>(), 0..100),
    ) {
        check_files(&[&first, &second]);
    }

    #[test]
    fn arbitrary_lines_never_panic(lines in prop::collection::vec(line(), 0..40)) {
        let text = lines.join("\n");
        let (first, second) = text.as_bytes().split_at(text.len() / 2);
        check_files(&[first, second]);
    }

    /// Another name for a server changes nothing in the result.
    #[test]
    fn output_does_not_depend_on_names(name in "[a-z][a-z0-9]{0,14}") {
        let result = |name: &str| {
            let text = format!("server {name}.example trust\nallow {name}.example\n");
            list(&[CHRONY, &text], chrony())
        };
        prop_assert_eq!(result(&name), result("a"));
    }

    /// A source without authentication never makes the result better.
    #[test]
    fn a_further_open_source_is_always_reported(is_first in any::<bool>()) {
        let open = "server z.example\n";
        let files = if is_first { [open, CHRONY] } else { [CHRONY, open] };
        let findings = list(&files, chrony());
        prop_assert_eq!(findings.len(), 1);
        prop_assert!(findings[0].starts_with("low TSC-PARTLY-AUTH"));
    }
}
