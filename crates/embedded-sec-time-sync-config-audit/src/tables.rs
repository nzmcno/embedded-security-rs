//! Names of the settings of each program, in alphabetical order, taken from the
//! manual pages as facts.

use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};
use crate::policy::{Policy, Program, Version};
use crate::text::Words;

/// Any number of words.
const ANY: u8 = u8::MAX;

/// A setting, or an option in the line of a time source.
pub(crate) struct Entry {
    pub(crate) name: &'static str,
    /// First version, if it is newer than the oldest version that was compared.
    since: Option<Version>,
    /// The only program that has it, if the table is for two.
    only: Option<Program>,
    /// Whether several lines with it are normal.
    many: bool,
    /// Number of words after the name.
    min: u8,
    max: u8,
}

const fn once(name: &'static str, min: u8, max: u8) -> Entry {
    Entry {
        name,
        since: None,
        only: None,
        many: false,
        min,
        max,
    }
}

const fn many(name: &'static str, min: u8, max: u8) -> Entry {
    let mut entry = once(name, min, max);
    entry.many = true;
    entry
}

/// An option without a value.
const fn flag(name: &'static str) -> Entry {
    once(name, 0, 0)
}

/// An option with a value in the next word.
const fn value(name: &'static str) -> Entry {
    once(name, 1, 1)
}

impl Entry {
    const fn since(mut self, major: u16, minor: u16, patch: u16) -> Self {
        self.since = Some(Version::new(major, minor, patch));
        self
    }

    const fn only(mut self, program: Program) -> Self {
        self.only = Some(program);
        self
    }

    pub(crate) const fn has_value(&self) -> bool {
        self.min > 0
    }

    fn fits(&self, program: Program) -> bool {
        self.only.is_none() || self.only == Some(program)
    }
}

/// Size of the largest table.
const LARGEST: usize = 94;

/// `chrony.conf`, versions 3.5 to 4.9.
static CHRONY: [Entry; LARGEST] = [
    once("acquisitionport", 1, 1),
    many("allow", 0, 2),
    once("authselectmode", 1, 1).since(4, 0, 0),
    many("bindacqaddress", 1, 1),
    once("bindacqdevice", 1, 1).since(4, 0, 0),
    many("bindaddress", 1, 1),
    many("bindcmdaddress", 1, 1),
    once("bindcmddevice", 1, 1).since(4, 0, 0),
    once("binddevice", 1, 1).since(4, 0, 0),
    many("broadcast", 2, 3),
    once("clientloglimit", 1, 1),
    once("clockprecision", 1, 1).since(4, 0, 0),
    many("cmdallow", 0, 2),
    many("cmddeny", 0, 2),
    once("cmdport", 1, 1),
    once("cmdratelimit", 0, ANY),
    once("combinelimit", 1, 1),
    many("confdir", 1, ANY).since(4, 0, 0),
    once("corrtimeratio", 1, 1),
    many("deny", 0, 2),
    once("driftfile", 1, 3),
    once("dscp", 1, 1).since(4, 0, 0),
    once("dumpdir", 1, 1),
    once("fallbackdrift", 2, 2),
    once("hwclockfile", 1, 1),
    many("hwtimestamp", 1, ANY),
    once("hwtstimeout", 1, 1).since(4, 4, 0),
    many("include", 1, 1),
    once("initstepslew", 1, ANY),
    once("keyfile", 1, 1),
    once("leapseclist", 1, 1).since(4, 6, 0),
    once("leapsecmode", 1, 1),
    once("leapsectz", 1, 1),
    once("local", 0, ANY),
    once("lock_all", 0, 0),
    once("log", 0, ANY),
    once("logbanner", 1, 1),
    once("logchange", 1, 1),
    once("logdir", 1, 1),
    once("mailonchange", 2, 2),
    once("makestep", 2, 2),
    once("manual", 0, 0),
    once("maxchange", 3, 3),
    once("maxclockerror", 1, 1),
    once("maxdistance", 1, 1),
    once("maxdrift", 1, 1),
    once("maxjitter", 1, 1),
    once("maxntsconnections", 1, 1).since(4, 0, 0),
    once("maxsamples", 1, 1),
    once("maxslewrate", 1, 1),
    once("maxstratum", 1, 1).since(4, 9, 0),
    once("maxtxbuffers", 1, 1).since(4, 9, 0),
    once("maxupdateskew", 1, 1),
    once("minsamples", 1, 1),
    once("minsources", 1, 1),
    once("minstratum", 1, 1).since(4, 9, 0),
    once("nocerttimecheck", 1, 1).since(4, 0, 0),
    once("noclientlog", 0, 0),
    once("nosystemcert", 0, 0).since(4, 0, 0),
    once("ntpsigndsocket", 1, 1),
    once("ntsaeads", 1, ANY).since(4, 6, 1),
    once("ntsdumpdir", 1, 1).since(4, 0, 0),
    once("ntsntpserver", 1, 1).since(4, 0, 0),
    once("ntsport", 1, 1).since(4, 0, 0),
    once("ntsprocesses", 1, 1).since(4, 0, 0),
    once("ntsratelimit", 0, ANY).since(4, 0, 0),
    once("ntsrefresh", 1, 1).since(4, 0, 0),
    once("ntsrotate", 1, 1).since(4, 0, 0),
    many("ntsservercert", 1, 1).since(4, 0, 0),
    many("ntsserverkey", 1, 1).since(4, 0, 0),
    many("ntstrustedcerts", 1, 2).since(4, 0, 0),
    once("opencommands", 0, ANY).since(4, 7, 0),
    many("peer", 1, ANY),
    once("pidfile", 1, 1),
    many("pool", 1, ANY),
    once("port", 1, 1),
    once("ptpdomain", 1, 1).since(4, 6, 0),
    once("ptpport", 1, 1).since(4, 2, 0),
    once("ratelimit", 0, ANY),
    many("refclock", 2, ANY),
    once("refresh", 1, 1).since(4, 4, 0),
    once("reselectdist", 1, 1),
    once("rtcautotrim", 1, 1),
    once("rtcdevice", 1, 1),
    once("rtcfile", 1, 1),
    once("rtconutc", 0, 0),
    once("rtcsync", 0, 0),
    once("sched_priority", 1, 1),
    many("server", 1, ANY),
    once("smoothtime", 2, 3),
    many("sourcedir", 1, ANY).since(4, 0, 0),
    once("stratumweight", 1, 1),
    once("tempcomp", 3, 6),
    once("user", 1, 1),
];

/// `ntp.conf`, ntpd 4.2.8 and NTPsec 1.1.3 to 1.2.5.
static NTP: [Entry; 56] = [
    once("automax", 0, ANY).only(Program::Ntpd),
    many("broadcast", 1, ANY).only(Program::Ntpd),
    once("broadcastclient", 0, ANY).only(Program::Ntpd),
    once("broadcastdelay", 1, ANY).only(Program::Ntpd),
    once("controlkey", 1, ANY),
    many("crypto", 0, ANY).only(Program::Ntpd),
    many("delrestrict", 1, ANY).only(Program::Ntpd),
    many("disable", 1, ANY),
    many("discard", 1, ANY).only(Program::Ntpd),
    once("driftfile", 1, ANY),
    once("dscp", 1, ANY),
    many("enable", 1, ANY),
    many("extra", 1, ANY).only(Program::Ntpsec),
    many("filegen", 1, ANY),
    many("fudge", 1, ANY),
    once("ident", 1, ANY).only(Program::Ntpd),
    many("includefile", 1, ANY),
    many("interface", 1, ANY),
    once("keys", 1, ANY),
    once("keysdir", 1, ANY).only(Program::Ntpd),
    once("leapfile", 1, ANY),
    once("leapsmearinterval", 1, ANY),
    many("limit", 1, ANY).only(Program::Ntpsec),
    many("logconfig", 0, ANY),
    once("logfile", 1, ANY),
    many("manycastclient", 1, ANY).only(Program::Ntpd),
    many("manycastserver", 1, ANY).only(Program::Ntpd),
    once("mdnstries", 1, ANY),
    many("mru", 1, ANY),
    many("multicastclient", 1, ANY).only(Program::Ntpd),
    many("nic", 1, ANY),
    once("nonvolatile", 1, ANY),
    many("nts", 1, ANY).only(Program::Ntpsec).since(1, 2, 0),
    many("peer", 1, ANY),
    many("phone", 1, ANY),
    once("pidfile", 1, ANY),
    many("pollskewlist", 0, ANY).only(Program::Ntpd),
    many("pool", 1, ANY),
    many("refclock", 1, ANY).only(Program::Ntpsec),
    once("requestkey", 1, ANY).only(Program::Ntpd),
    many("reset", 1, ANY),
    many("restrict", 1, ANY),
    once("revoke", 0, ANY).only(Program::Ntpd),
    many("rlimit", 1, ANY),
    once("saveconfigdir", 1, ANY).only(Program::Ntpd),
    many("server", 1, ANY),
    many("setvar", 1, ANY),
    many("statistics", 1, ANY),
    once("statsdir", 1, ANY),
    many("tinker", 1, ANY),
    many("tos", 1, ANY),
    many("trap", 1, ANY).only(Program::Ntpd),
    many("trustedkey", 1, ANY),
    many("ttl", 1, ANY).only(Program::Ntpd),
    many("unpeer", 1, ANY),
    many("unrestrict", 1, ANY).only(Program::Ntpsec),
];

/// Section `[Time]` of `timesyncd.conf`, systemd 263.
static TIMESYNCD: [Entry; 7] = [
    once("ConnectionRetrySec", 0, ANY).since(248, 0, 0),
    many("FallbackNTP", 0, ANY),
    many("NTP", 0, ANY),
    once("PollIntervalMaxSec", 0, ANY),
    once("PollIntervalMinSec", 0, ANY),
    once("RootDistanceMaxSec", 0, ANY),
    once("SaveIntervalSec", 0, ANY).since(250, 0, 0),
];

/// Options of `server`, `pool` and `peer` in chrony.
static CHRONY_SOURCE: [Entry; 37] = [
    value("asymmetry"),
    flag("auto_offline"),
    flag("burst"),
    value("certset").since(4, 1, 0),
    flag("copy").since(4, 1, 0),
    value("extfield").since(4, 2, 0),
    value("filter"),
    flag("iburst"),
    flag("ipv4").since(4, 6, 0),
    flag("ipv6").since(4, 6, 0),
    value("key"),
    value("maxdelay"),
    value("maxdelaydevratio"),
    value("maxdelayquant").since(4, 3, 0),
    value("maxdelayratio"),
    value("maxntsretry").since(4, 9, 0),
    value("maxpoll"),
    value("maxsamples"),
    value("maxsources"),
    value("maxunreach").since(4, 8, 0),
    value("mindelay"),
    value("minpoll"),
    value("minsamples"),
    value("minstratum"),
    flag("noselect"),
    flag("nts").since(4, 0, 0),
    value("ntsport").since(4, 0, 0),
    flag("offline"),
    value("offset"),
    value("polltarget"),
    value("port"),
    flag("prefer"),
    value("presend"),
    flag("require"),
    flag("trust"),
    value("version"),
    flag("xleave"),
];

/// Options of `refclock` in chrony.
static CHRONY_CLOCK: [Entry; 24] = [
    value("delay"),
    value("dpoll"),
    value("filter"),
    flag("local").since(4, 3, 0),
    value("lock"),
    value("maxdispersion"),
    value("maxlockage"),
    value("maxsamples"),
    value("maxunreach").since(4, 8, 0),
    value("minsamples"),
    flag("noselect"),
    value("offset"),
    flag("optional").since(4, 9, 0),
    value("poll"),
    flag("pps"),
    value("precision"),
    flag("prefer"),
    value("rate"),
    value("refid"),
    flag("require"),
    value("stratum"),
    flag("tai"),
    flag("trust"),
    value("width"),
];

/// Options of `refclock` in NTPsec. `noselect` and `true` are options of all sources.
static NTP_CLOCK: [Entry; 19] = [
    value("baud"),
    value("flag1"),
    value("flag2"),
    value("flag3"),
    value("flag4"),
    value("maxpoll"),
    value("minpoll"),
    value("mode"),
    flag("noselect"),
    value("path"),
    value("ppspath"),
    flag("prefer"),
    value("refid"),
    value("stratum"),
    value("subtype"),
    value("time1"),
    value("time2"),
    flag("true"),
    value("unit"),
];

/// Options of the lines of `ntp.conf` that name a source.
static NTP_SOURCE: [Entry; 21] = [
    value("aead").only(Program::Ntpsec).since(1, 2, 0),
    flag("autokey").only(Program::Ntpd),
    value("bias").only(Program::Ntpsec),
    flag("burst"),
    value("ca").only(Program::Ntpsec).since(1, 2, 0),
    flag("iburst"),
    value("ident").only(Program::Ntpd),
    value("key"),
    value("maxpoll"),
    value("minpoll"),
    value("mode"),
    flag("noselect"),
    flag("noval").only(Program::Ntpsec).since(1, 2, 0),
    flag("nts").only(Program::Ntpsec).since(1, 2, 0),
    flag("preempt"),
    flag("prefer"),
    flag("true"),
    value("ttl").only(Program::Ntpd),
    value("version"),
    flag("xleave").only(Program::Ntpd),
    flag("xmtnonce").only(Program::Ntpd),
];

fn table(program: Program) -> &'static [Entry] {
    match program {
        Program::Chrony => &CHRONY,
        Program::Ntpd | Program::Ntpsec | Program::BusyboxNtpd => &NTP,
        Program::Timesyncd => &TIMESYNCD,
    }
}

fn is_same(name: &str, word: &[u8], program: Program) -> bool {
    if program == Program::Chrony {
        name.as_bytes().eq_ignore_ascii_case(word)
    } else {
        name.as_bytes() == word
    }
}

fn is_known_elsewhere(word: &[u8]) -> bool {
    CHRONY
        .iter()
        .chain(&NTP)
        .chain(&TIMESYNCD)
        .any(|entry| entry.name.as_bytes() == word)
}

/// Which settings were there, and what was wrong with their names.
pub(crate) struct Settings {
    policy: Policy,
    last: [Option<Place>; LARGEST],
    newer: Tally,
}

impl Settings {
    pub(crate) const fn new(policy: Policy) -> Self {
        Self {
            policy,
            last: [None; LARGEST],
            newer: Tally::NONE,
        }
    }

    pub(crate) const fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Looks up the setting `name` with the words after it. Reports what is wrong
    /// with it, and returns it if it can be judged.
    pub(crate) fn find(
        &mut self,
        place: Place,
        name: &[u8],
        words: Words<'_>,
        report: &mut dyn Report,
    ) -> Option<&'static str> {
        let program = self.policy.program();
        let known = table(program)
            .iter()
            .enumerate()
            .find(|(_, entry)| entry.fits(program) && is_same(entry.name, name, program));
        let count = words.count();
        let Some((index, entry)) = known else {
            // A line such as `7 SHA1 ...` belongs into the key file.
            let is_key = count > 0 && name.iter().all(u8::is_ascii_digit);
            let kind = if is_key {
                FindingKind::SecretInText
            } else if is_known_elsewhere(name) {
                FindingKind::OptionForeign
            } else {
                FindingKind::OptionUnknown
            };
            report.add(Finding::new(Severity::Medium, kind).at(Some(place)));
            return None;
        };
        let finding = |severity, kind| {
            Finding::new(severity, kind)
                .at(Some(place))
                .option(entry.name)
        };
        self.check_version(entry, place, report);
        if count < usize::from(entry.min) {
            report.add(finding(Severity::Medium, FindingKind::ValueMissing));
            return None;
        }
        if entry.max != ANY && count > usize::from(entry.max) {
            report.add(finding(Severity::Medium, FindingKind::WordUnknown));
        }
        if let Some(slot) = self.last.get_mut(index) {
            let before = slot.replace(place);
            if before.is_some() && !entry.many {
                let severity = if self.is_last_used() {
                    Severity::Low
                } else {
                    Severity::Medium
                };
                let kind = FindingKind::OptionRepeated;
                report.add(finding(severity, kind).related(before));
            }
        }
        Some(entry.name)
    }

    /// Looks up an option in the line of a time source.
    pub(crate) fn source_option(
        &mut self,
        place: Place,
        word: &[u8],
        report: &mut dyn Report,
    ) -> Option<&'static Entry> {
        let options: &'static [Entry] = if self.policy.program() == Program::Chrony {
            &CHRONY_SOURCE
        } else {
            &NTP_SOURCE
        };
        self.option(options, place, word, report)
    }

    /// Looks up an option in a line with `refclock`.
    pub(crate) fn clock_option(
        &mut self,
        place: Place,
        word: &[u8],
        report: &mut dyn Report,
    ) -> Option<&'static Entry> {
        let options: &'static [Entry] = if self.policy.program() == Program::Chrony {
            &CHRONY_CLOCK
        } else {
            &NTP_CLOCK
        };
        self.option(options, place, word, report)
    }

    fn option(
        &mut self,
        options: &'static [Entry],
        place: Place,
        word: &[u8],
        report: &mut dyn Report,
    ) -> Option<&'static Entry> {
        let program = self.policy.program();
        let entry = options
            .iter()
            .find(|entry| entry.fits(program) && is_same(entry.name, word, program))?;
        self.check_version(entry, place, report);
        Some(entry)
    }

    fn check_version(&mut self, entry: &'static Entry, place: Place, report: &mut dyn Report) {
        let Some(since) = entry.since else {
            return;
        };
        match self.policy.version() {
            None => self.newer.add(place, entry.name),
            Some(version) if version < since => report.add(
                Finding::new(Severity::Medium, FindingKind::OptionVersion)
                    .at(Some(place))
                    .option(entry.name),
            ),
            Some(_) => {}
        }
    }

    /// Whether the manual says that the last one counts if a setting is repeated.
    fn is_last_used(&self) -> bool {
        match self.policy.program() {
            Program::Timesyncd => true,
            Program::Chrony => self.policy.is_at_least(Version::new(4, 0, 0)),
            _ => false,
        }
    }

    /// Place of the last line with this setting. `name` has to be in the table.
    pub(crate) fn place(&self, name: &str) -> Option<Place> {
        let position = table(self.policy.program())
            .iter()
            .position(|entry| entry.name == name);
        debug_assert!(position.is_some(), "setting is not in the table");
        self.last.get(position?).copied().flatten()
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        self.place(name).is_some()
    }

    /// Reports a finding about a setting, if it is there.
    pub(crate) fn report(
        &self,
        name: &'static str,
        severity: Severity,
        kind: FindingKind,
        report: &mut dyn Report,
    ) {
        if let Some(place) = self.place(name) {
            report.add(Finding::new(severity, kind).at(Some(place)).option(name));
        }
    }

    /// Reports settings that not every version in question has.
    pub(crate) fn report_newer(&self, report: &mut dyn Report) {
        self.newer
            .report(Severity::Info, FindingKind::OptionVersion, report);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Findings;
    use crate::text::words;
    use std::vec::Vec;

    const PLACE: Place = Place { file: 0, line: 1 };

    #[test]
    fn tables_are_sorted_and_unique() {
        let all: [&[Entry]; 7] = [
            &CHRONY,
            &NTP,
            &TIMESYNCD,
            &CHRONY_SOURCE,
            &CHRONY_CLOCK,
            &NTP_SOURCE,
            &NTP_CLOCK,
        ];
        for entries in all {
            assert!(entries.len() <= LARGEST);
            assert!(entries.windows(2).all(|pair| pair[0].name < pair[1].name));
            assert!(entries.iter().all(|entry| entry.min <= entry.max));
        }
    }

    /// Kinds of the findings for the settings in these lines.
    fn kinds(policy: Policy, lines: &[&str]) -> Vec<(Severity, FindingKind)> {
        let mut findings = Findings::<16>::new();
        let mut settings = Settings::new(policy);
        for line in lines {
            let mut words = words(line.as_bytes());
            let name = words.next().expect("the tests have no empty lines");
            settings.find(PLACE, name, words, &mut findings);
        }
        settings.report_newer(&mut findings);
        findings
            .iter()
            .map(|finding| (finding.severity, finding.kind))
            .collect()
    }

    #[test]
    fn names() {
        use FindingKind::*;
        use Severity::{Info, Low, Medium};
        let chrony = Policy::new(Program::Chrony);
        let ntpd = Policy::new(Program::Ntpd);
        let ntpsec = Policy::new(Program::Ntpsec);
        assert!(kinds(chrony, &["MakeStep 1 3", "allow"]).is_empty());
        assert_eq!(kinds(chrony, &["tinker panic 0"]), [(Medium, OptionForeign)]);
        assert_eq!(kinds(chrony, &["nonsense"]), [(Medium, OptionUnknown)]);
        assert_eq!(kinds(chrony, &["7 SHA1 x"]), [(Medium, SecretInText)]);
        assert_eq!(kinds(chrony, &["7"]), [(Medium, OptionUnknown)]);
        assert_eq!(kinds(chrony, &["makestep 1"]), [(Medium, ValueMissing)]);
        assert_eq!(kinds(chrony, &["makestep 1 2 3"]), [(Medium, WordUnknown)]);
        assert_eq!(kinds(ntpd, &["Server a"]), [(Medium, OptionUnknown)]);
        assert_eq!(kinds(ntpd, &["nts enable"]), [(Medium, OptionForeign)]);
        assert_eq!(kinds(ntpsec, &["nts enable"]), [(Info, OptionVersion)]);
        assert_eq!(kinds(ntpsec, &["trap a"]), [(Medium, OptionForeign)]);
        assert!(kinds(ntpsec, &["pidfile /run/ntpd.pid"]).is_empty());
        // The manuals show these without a value.
        assert!(kinds(chrony, &["log"]).is_empty());
        assert!(kinds(ntpd, &["automax", "revoke", "pollskewlist"]).is_empty());

        let twice = ["port 1", "port 2"];
        assert_eq!(kinds(chrony, &twice), [(Medium, OptionRepeated)]);
        let new = chrony.with_version(Version::new(4, 0, 0));
        assert_eq!(kinds(new, &twice), [(Low, OptionRepeated)]);
        assert!(kinds(new, &["allow 192.0.2.1", "allow 192.0.2.2"]).is_empty());

        assert_eq!(kinds(chrony, &["opencommands"]), [(Info, OptionVersion)]);
        assert_eq!(kinds(new, &["opencommands"]), [(Medium, OptionVersion)]);
        assert!(kinds(new, &["ntsport 4460"]).is_empty());
    }

    #[test]
    fn places() {
        let mut findings = Findings::<4>::new();
        let mut settings = Settings::new(Policy::new(Program::Ntpd));
        let later = Place { file: 1, line: 9 };
        settings.find(PLACE, b"keys", words(b"a"), &mut findings);
        settings.find(later, b"keys", words(b"b"), &mut findings);
        assert_eq!(settings.place("keys"), Some(later));
        assert!(!settings.has("driftfile"));
        assert_eq!(findings.iter().next().and_then(|f| f.related), Some(PLACE));
    }
}
