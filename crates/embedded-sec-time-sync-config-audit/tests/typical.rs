//! Whole files.

use embedded_sec_time_sync_config_audit::{
    audit, Clock, Policy, Program, Severity, Version,
};

#[test]
fn the_example() {
    let config = include_bytes!("../examples/chrony.conf").as_slice();
    let policy = Policy::new(Program::Chrony)
        .with_version(Version::new(4, 6, 1))
        .with_clock(Clock::NoBattery);
    let findings = audit::<48>(&[config], &policy);
    let texts: Vec<String> = findings.iter().map(ToString::to_string).collect();
    // The README shows the same lines.
    assert_eq!(
        texts,
        [
            "[info] TSC-ONE-IS-ENOUGH: a single reachable source is enough to set the clock",
            "[low] TSC-PARTLY-AUTH: file 0, line 2: pool: time source without authentication \
             next to authenticated ones",
            "[medium] TSC-STEP-ANYTIME: file 0, line 5: makestep: clock can jump by any amount \
             at any time",
            "[info] TSC-NO-LIMIT: maxchange: no useful limit for the size of a correction",
            "[medium] TSC-SERVER-OPEN: file 0, line 7: allow: time service answers everybody",
            "[high] TSC-INCLUDE: file 0, line 8: include: more settings are read here, their \
             text can change every result",
        ]
    );
}

/// The advice of the README, for each program.
#[test]
fn the_advice() {
    let highest = |policy: Policy, text: &str| {
        audit::<48>(&[text.as_bytes()], &policy).highest_severity()
    };
    let chrony = Policy::new(Program::Chrony)
        .with_version(Version::new(4, 6, 1))
        .with_clock(Clock::NoBattery);
    let text = "\
server a.example iburst nts
server b.example iburst nts
server c.example iburst nts
server d.example iburst nts
minsources 2
makestep 1 3
driftfile /var/lib/chrony/drift
user chrony
";
    assert_eq!(highest(chrony, text), Some(Severity::Info));

    let ntpsec = Policy::new(Program::Ntpsec)
        .with_version(Version::new(1, 2, 2))
        .with_clock(Clock::NoBattery)
        .with_large_first_step(true);
    let text = "\
server a.example iburst nts
server b.example iburst nts
server c.example iburst nts
server d.example iburst nts
tos minsane 2
driftfile /var/lib/ntp/ntp.drift
restrict default kod limited nomodify noquery
restrict 127.0.0.1
restrict ::1
";
    // Time is served with a rate limit.
    assert_eq!(highest(ntpsec, text), Some(Severity::Low));

    let ntpd = Policy::new(Program::Ntpd)
        .with_version(Version::new(4, 2, 8))
        .with_clock(Clock::NoBattery)
        .with_large_first_step(true);
    let text = "\
keys /etc/ntp.keys
trustedkey 1 2 3 4
server a.example iburst key 1
server b.example iburst key 2
server c.example iburst key 3
server d.example iburst key 4
tos minsane 2
driftfile /var/lib/ntp/ntp.drift
restrict default kod limited nomodify notrap nopeer noquery
restrict source nomodify notrap noquery
restrict 127.0.0.1
restrict ::1
";
    assert_eq!(highest(ntpd, text), Some(Severity::Low));
}
