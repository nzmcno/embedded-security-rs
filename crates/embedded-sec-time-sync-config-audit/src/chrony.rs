//! `chrony.conf`.

use core::net::IpAddr;

use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};
use crate::policy::{Policy, Program, Version};
use crate::reader;
use crate::sources::{Minimum, Mix, Protection, Sources, LARGEST_LIMIT, POOL};
use crate::tables::Settings;
use crate::text::{self, Words};

/// Default of `maxdistance`, in thousandths of a second.
const MAX_DISTANCE: i64 = 3000;

/// Updates after which `maxchange` still counts as a limit, in thousandths: 100. This
/// crate's own judgement.
const LATEST_START: i64 = 100_000;

/// Largest value of `maxsources`.
const MAX_POOL: u32 = 16;

/// Who is let in by `allow` or `cmdallow`.
struct Access {
    /// For IPv4 and IPv6: a rule for everybody, or for so many that it makes no
    /// difference, with the length of its network part.
    broad: [Option<(Place, u8)>; 2],
    listed: Tally,
}

impl Access {
    const NONE: Self = Self {
        broad: [None; 2],
        listed: Tally::NONE,
    };

    fn is_open(&self) -> bool {
        self.broad.iter().any(Option::is_some)
    }

    fn is_empty(&self) -> bool {
        !self.is_open() && self.listed.is_empty()
    }

    fn first_open(&self) -> Option<Place> {
        self.broad.iter().flatten().map(|(place, _)| *place).next()
    }

    /// Follows a rule. The answer is `false` if it cannot be read.
    fn follow(
        &mut self,
        place: Place,
        option: &'static str,
        mut words: Words<'_>,
        is_allowed: bool,
    ) -> bool {
        let first = words.next();
        let is_override = first.is_some_and(|word| word.eq_ignore_ascii_case(b"all"));
        let subnet = if is_override { words.next() } else { first };
        let Some(subnet) = subnet else {
            for slot in &mut self.broad {
                if is_allowed {
                    open(slot, place, 0);
                } else {
                    close(slot, is_override);
                }
            }
            if !is_allowed && is_override {
                self.listed = Tally::NONE;
            }
            return true;
        };
        let Some(network) = text::network(subnet) else {
            // A name stands for one address.
            if is_allowed {
                self.listed.add(place, option);
            }
            return !subnet.contains(&b'/');
        };
        let [v4, v6] = &mut self.broad;
        let slot = if network.is_v6() { v6 } else { v4 };
        if is_allowed && network.is_broad() {
            open(slot, place, network.length);
        } else if is_allowed && !network.is_loopback() {
            self.listed.add(place, option);
        } else if !is_allowed && network.length == 0 {
            close(slot, is_override);
        }
        true
    }
}

fn open(slot: &mut Option<(Place, u8)>, place: Place, length: u8) {
    // The narrowest rule is the hardest to withdraw.
    *slot = Some(match *slot {
        Some((first, known)) => (first, known.max(length)),
        None => (place, length),
    });
}

/// Follows a rule that denies everybody. Without `all`, it replaces only a rule for
/// the same network.
fn close(slot: &mut Option<(Place, u8)>, is_override: bool) {
    *slot = slot.filter(|(_, length)| !is_override && *length > 0);
}

struct State {
    sources: Sources,
    /// `initstepslew` with servers, which cannot have authentication.
    start_servers: Tally,
    /// Lines with `nts` that use set 0 of the certificates, and those with another set.
    nts: [Option<Place>; 2],
    /// Lines with `ntstrustedcerts` for set 0 and for other sets.
    certificates: [Option<Place>; 2],
    /// Whether a source with authentication has both `require` and `trust`.
    has_anchor: bool,
    /// Whether a source without authentication has `trust`.
    trusts_open: bool,
    mix: Option<Mix>,
    minimum: Option<u32>,
    makestep_limit: Option<i64>,
    /// `maxchange`: the offset and the number of updates before it counts.
    max_change: Option<(i64, i64)>,
    max_distance: Option<i64>,
    unchecked_updates: Option<i64>,
    is_server_off: bool,
    is_monitoring_off: bool,
    is_port_fixed: bool,
    is_root: Option<bool>,
    clients: Access,
    monitors: Access,
    /// Whether monitoring listens beyond loopback, for IPv4 and IPv6.
    monitoring: [Option<Place>; 2],
}

pub(crate) fn audit(files: &[&[u8]], policy: &Policy, report: &mut dyn Report) {
    let mut settings = Settings::new(*policy);
    let mut state = State {
        sources: Sources::NONE,
        start_servers: Tally::NONE,
        nts: [None; 2],
        certificates: [None; 2],
        has_anchor: false,
        trusts_open: false,
        mix: None,
        minimum: None,
        makestep_limit: None,
        max_change: None,
        max_distance: None,
        unchecked_updates: None,
        is_server_off: false,
        is_monitoring_off: false,
        is_port_fixed: false,
        is_root: None,
        clients: Access::NONE,
        monitors: Access::NONE,
        monitoring: [None; 2],
    };
    for (place, line) in reader::contents(files, Program::Chrony) {
        let mut words = text::words(line);
        let Some(name) = words.next() else {
            continue;
        };
        let Some(name) = settings.find(place, name, words.clone(), report) else {
            continue;
        };
        check_files(name, place, words.clone(), report);
        let is_understood = match name {
            "server" | "pool" | "peer" => {
                state.source(&mut settings, place, name, words, report);
                true
            }
            "refclock" => state.clock(&mut settings, place, words, report),
            _ => state.line(place, name, words),
        };
        if !is_understood {
            report.add(
                Finding::new(Severity::Medium, FindingKind::ValueMalformed)
                    .at(Some(place))
                    .option(name),
            );
        }
    }
    settings.report_newer(report);
    state.judge_sources(&settings, report);
    state.judge_clock(&settings, report);
    state.judge_services(&settings, report);
    judge_system(&settings, state.is_root, report);
}

/// Reports paths in directories that everybody can write to.
fn check_files(name: &'static str, place: Place, words: Words<'_>, report: &mut dyn Report) {
    let (severity, skipped, taken) = match name {
        "confdir" | "sourcedir" => (Severity::High, 0, usize::MAX),
        "bindcmdaddress" | "include" | "keyfile" | "ntsdumpdir" | "ntsserverkey" => {
            (Severity::High, 0, 1)
        }
        "ntstrustedcerts" => (Severity::High, words.clone().count().saturating_sub(1), 1),
        "driftfile" | "dumpdir" | "hwclockfile" | "leapseclist" | "logdir" | "ntpsigndsocket"
        | "ntsservercert" | "pidfile" | "rtcfile" | "tempcomp" => (Severity::Medium, 0, 1),
        _ => return,
    };
    for path in words.skip(skipped).take(taken) {
        reader::check_path(path, place, name, severity, report);
    }
}

/// Reads a number of seconds or updates into a slot. The answer is `false` if it is
/// not one.
fn read(slot: &mut Option<i64>, word: Option<&[u8]>) -> bool {
    let value = word.and_then(text::thousandths);
    if value.is_some() {
        *slot = value;
    }
    value.is_some()
}

impl State {
    fn source(
        &mut self,
        settings: &mut Settings,
        place: Place,
        name: &'static str,
        mut words: Words<'_>,
        report: &mut dyn Report,
    ) {
        // The name or address.
        words.next();
        let mut protection = Protection::None;
        let mut servers = if name == "pool" { POOL } else { 1 };
        let mut has_key = false;
        let mut has_nts = false;
        let mut has_other_set = false;
        let mut is_used = true;
        let mut is_trusted = false;
        let mut is_required = false;
        let mut is_unknown = false;
        while let Some(word) = words.next() {
            let Some(option) = settings.source_option(place, word, report) else {
                is_unknown = true;
                continue;
            };
            let mut add = |kind| {
                report.add(
                    Finding::new(Severity::Medium, kind)
                        .at(Some(place))
                        .option(option.name),
                );
            };
            let value = if option.has_value() {
                let value = words.next();
                if value.is_none() {
                    add(FindingKind::ValueMissing);
                }
                value
            } else {
                None
            };
            let number = value.and_then(text::number);
            match option.name {
                "nts" if name == "peer" => add(FindingKind::WithoutEffect),
                "nts" => {
                    let is_too_old = settings
                        .policy()
                        .version()
                        .is_some_and(|version| version < Version::new(4, 0, 0));
                    if !is_too_old {
                        protection = Protection::Good;
                        has_nts = true;
                    }
                }
                "key" if number.is_some_and(|key| key > 0) => {
                    protection = Protection::Good;
                    has_key = true;
                }
                "maxsources" if name != "pool" => add(FindingKind::WithoutEffect),
                "maxsources" if number.is_some() => {
                    servers = number.unwrap_or(POOL).min(MAX_POOL);
                }
                "certset" if number.is_some() => has_other_set = number != Some(0),
                "certset" | "key" | "maxsources" if value.is_some() => {
                    add(FindingKind::ValueMalformed);
                }
                "noselect" => is_used = false,
                "require" => is_required = true,
                "trust" => is_trusted = true,
                _ => {}
            }
        }
        if has_nts {
            let [first_set, other_sets] = &mut self.nts;
            let slot = if has_other_set { other_sets } else { first_set };
            *slot = slot.or(Some(place));
        }
        let finding = |severity, kind| Finding::new(severity, kind).at(Some(place)).option(name);
        if is_unknown {
            report.add(finding(Severity::Medium, FindingKind::WordUnknown));
        }
        if has_key {
            self.sources.keyed.add(place, name);
        }
        if name == "peer" && protection == Protection::None {
            report.add(finding(Severity::Medium, FindingKind::PeerOpen));
        }
        if !is_used {
            return;
        }
        self.sources.add(place, name, protection, servers);
        let is_open = protection == Protection::None;
        self.has_anchor |= !is_open && is_trusted && is_required;
        self.trusts_open |= is_open && is_trusted;
        if is_trusted {
            let severity = if protection == Protection::Good {
                Severity::Low
            } else {
                Severity::Medium
            };
            report.add(finding(severity, FindingKind::SourceTrusted));
        }
    }

    /// Follows a `refclock` line. The answer is `false` if the driver is not known.
    fn clock(
        &mut self,
        settings: &mut Settings,
        place: Place,
        mut words: Words<'_>,
        report: &mut dyn Report,
    ) -> bool {
        let driver = words.next().unwrap_or_default();
        let parameter = words.next().unwrap_or_default();
        let is = |name: &[u8]| driver.eq_ignore_ascii_case(name);
        let mut options = parameter.split(|byte| *byte == b':');
        let start = options.next().unwrap_or_default();
        // Pulses alone do not tell the time.
        let mut has_time = !is(b"PPS");
        if is(b"SHM") {
            // Without the option, only the owner can write.
            let may_others_write = options
                .filter_map(|option| option.strip_prefix(b"perm="))
                .any(|mode| mode.iter().rev().take(2).any(|digit| digit & 2 != 0));
            let severity = if may_others_write {
                Severity::Medium
            } else {
                Severity::Low
            };
            report.add(
                Finding::new(severity, FindingKind::SharedMemory)
                    .at(Some(place))
                    .option("refclock"),
            );
        } else if is(b"SOCK") {
            reader::check_path(start, place, "refclock", Severity::High, report);
        } else if is(b"PHC") {
            has_time = !options.any(|option| option.eq_ignore_ascii_case(b"extpps"));
        } else if !is(b"PPS") && !is(b"RTC") && !is(b"SENSOR") {
            return false;
        }

        let finding = |kind| {
            Finding::new(Severity::Medium, kind)
                .at(Some(place))
                .option("refclock")
        };
        let mut is_used = true;
        let mut is_unknown = false;
        while let Some(word) = words.next() {
            let Some(option) = settings.clock_option(place, word, report) else {
                is_unknown = true;
                continue;
            };
            if option.has_value() && words.next().is_none() {
                report.add(finding(FindingKind::ValueMissing));
            }
            match option.name {
                "noselect" => is_used = false,
                // The second one only steadies the clock and is never selected.
                "pps" | "local" => has_time = false,
                _ => {}
            }
        }
        if is_unknown {
            report.add(finding(FindingKind::WordUnknown));
        }
        if is_used && has_time {
            self.sources.add_clock(place, "refclock");
        }
        true
    }

    /// Follows all other lines. The answer is `false` if the value cannot be judged.
    fn line(&mut self, place: Place, name: &'static str, mut words: Words<'_>) -> bool {
        match name {
            "allow" | "deny" => self.clients.follow(place, name, words, name == "allow"),
            "cmdallow" | "cmddeny" => {
                let is_allowed = name == "cmdallow";
                self.monitors.follow(place, name, words, is_allowed)
            }
            "authselectmode" => {
                let word = words.next().unwrap_or_default();
                let is = |name: &[u8]| word.eq_ignore_ascii_case(name);
                let mix = if is(b"require") {
                    Mix::Required
                } else if is(b"prefer") {
                    Mix::Preferred
                } else if is(b"mix") {
                    Mix::Checked
                } else if is(b"ignore") {
                    Mix::Ignored
                } else {
                    return false;
                };
                self.mix = Some(mix);
                true
            }
            "bindcmdaddress" => self.bind_monitoring(place, words.next().unwrap_or_default()),
            "minsources" => {
                let number = words.next().and_then(text::number);
                self.minimum = number.or(self.minimum);
                number.is_some()
            }
            "port" | "cmdport" | "acquisitionport" => {
                let Some(port) = words.next().and_then(text::number) else {
                    return false;
                };
                match name {
                    "port" => self.is_server_off = port == 0,
                    "cmdport" => self.is_monitoring_off = port == 0,
                    _ => self.is_port_fixed = port != 0,
                }
                port <= u32::from(u16::MAX)
            }
            "makestep" => {
                let mut threshold = None;
                read(&mut threshold, words.next()) & read(&mut self.makestep_limit, words.next())
            }
            "maxchange" => {
                let mut next = || words.next().and_then(text::thousandths);
                let (offset, start, ignored) = (next(), next(), next());
                let (Some(offset), Some(start), Some(_)) = (offset, start, ignored) else {
                    return false;
                };
                self.max_change = Some((offset, start));
                true
            }
            "initstepslew" => {
                let is_read = words.next().and_then(text::thousandths).is_some();
                // Without a server, nothing is measured.
                if words.next().is_some() {
                    self.start_servers.add(place, name);
                }
                is_read
            }
            "ntstrustedcerts" => {
                // One word is the file, two are a set and the file.
                let first = words.next();
                let mut set = Some(0);
                if words.next().is_some() {
                    set = first.and_then(text::number);
                }
                let [first_set, other_sets] = &mut self.certificates;
                match set {
                    Some(0) => *first_set = Some(place),
                    Some(_) => *other_sets = Some(place),
                    None => return false,
                }
                true
            }
            "maxdistance" => read(&mut self.max_distance, words.next()),
            "nocerttimecheck" => read(&mut self.unchecked_updates, words.next()),
            "user" => {
                let user = words.next().unwrap_or_default();
                self.is_root = Some(user == b"root" || user == b"0");
                true
            }
            _ => true,
        }
    }

    fn bind_monitoring(&mut self, place: Place, word: &[u8]) -> bool {
        if word.starts_with(b"/") {
            // The Unix socket.
            return true;
        }
        let address = core::str::from_utf8(word).ok().map(str::parse::<IpAddr>);
        let Some(Ok(address)) = address else {
            return false;
        };
        let [v4, v6] = &mut self.monitoring;
        let slot = if address.is_ipv6() { v6 } else { v4 };
        *slot = (!address.is_loopback()).then_some(place);
        true
    }

    /// What chronyd does with sources without authentication.
    fn mix(&self, settings: &Settings) -> Mix {
        // Before 4.0, all sources counted the same. NTS and the setting itself show
        // that the version is newer.
        let is_new = match settings.policy().version() {
            Some(version) => version >= Version::new(4, 0, 0),
            None => self.nts.iter().any(Option::is_some) || self.mix.is_some(),
        };
        let mix = if is_new {
            self.mix.unwrap_or(Mix::Checked)
        } else {
            Mix::Ignored
        };
        // `mix` does nothing but set these options, which can also be in the lines.
        if mix == Mix::Ignored && self.has_anchor && !self.trusts_open {
            Mix::Checked
        } else {
            mix
        }
    }

    fn judge_sources(&self, settings: &Settings, report: &mut dyn Report) {
        let mix = self.mix(settings);
        let number = self.minimum.unwrap_or(1);
        let minimum = Minimum {
            place: settings.place("minsources"),
            smallest: number,
            largest: number,
        };
        self.sources.report(mix, minimum, report);
        self.start_servers.report(Severity::Medium, FindingKind::StartOpen, report);
        if !settings.has("keyfile") {
            let kind = FindingKind::KeyUnusable;
            self.sources.keyed.report(Severity::Medium, kind, report);
        }
        if self.max_distance.is_some_and(|limit| limit > MAX_DISTANCE) {
            settings.report("maxdistance", Severity::Low, FindingKind::RootDistance, report);
        }
        if self.is_port_fixed {
            settings.report("acquisitionport", Severity::Low, FindingKind::FixedPort, report);
        }
        self.judge_certificates(settings, report);
    }

    fn judge_certificates(&self, settings: &Settings, report: &mut dyn Report) {
        let [first_set, other_sets] = self.nts;
        if first_set.is_none() && other_sets.is_none() {
            return;
        }
        let [first_list, other_lists] = self.certificates;
        // Set 0 has the certificates of the system, other sets start empty.
        let without_system = settings.has("nosystemcert");
        let none = FindingKind::CertificateNoRoots;
        if first_set.is_some() && without_system && first_list.is_none() {
            settings.report("nosystemcert", Severity::Medium, none, report);
        }
        if other_sets.is_some() && other_lists.is_none() {
            let finding = Finding::new(Severity::Medium, none).at(other_sets);
            report.add(finding.option("certset"));
        }
        if first_set.is_some() && !without_system && first_list.is_some() {
            let finding = Finding::new(Severity::Info, FindingKind::CertificateAdded);
            report.add(finding.at(first_list).option("ntstrustedcerts"));
        }
        if self.unchecked_updates.is_some_and(|updates| updates > 0) {
            // Few certificates are trusted then.
            let is_limited = first_set.is_none() || (without_system && first_list.is_some());
            let severity = if is_limited {
                Severity::Low
            } else {
                Severity::Medium
            };
            let kind = FindingKind::CertificateTime;
            settings.report("nocerttimecheck", severity, kind, report);
        }
    }

    fn judge_clock(&self, settings: &Settings, report: &mut dyn Report) {
        // A limit of years, or one that starts after days, prevents nothing.
        let has_limit = self
            .max_change
            .is_some_and(|(offset, start)| offset <= LARGEST_LIMIT && start <= LATEST_START);
        let steps = self.makestep_limit.unwrap_or(0);
        if steps < 0 {
            let is_protected = self.sources.is_protected(self.mix(settings));
            let severity = if has_limit || is_protected {
                Severity::Low
            } else {
                Severity::Medium
            };
            settings.report("makestep", severity, FindingKind::StepAnytime, report);
        }
        if let Some(severity) = settings.policy().after_start() {
            if steps == 0 && self.start_servers.is_empty() {
                let finding = Finding::new(severity, FindingKind::NoStep);
                report.add(finding.at(settings.place("makestep")).option("makestep"));
            }
            if self.max_change.is_some_and(|(_, start)| start <= 0) {
                settings.report("maxchange", severity, FindingKind::GivesUp, report);
            }
        }
        if !has_limit {
            let finding = Finding::new(Severity::Info, FindingKind::NoLimit);
            report.add(finding.at(settings.place("maxchange")).option("maxchange"));
        }
    }

    fn judge_services(&self, settings: &Settings, report: &mut dyn Report) {
        let policy = settings.policy();
        let is_serving = !self.is_server_off && !self.clients.is_empty();
        if is_serving && self.clients.is_open() {
            let severity = if settings.has("ratelimit") {
                Severity::Low
            } else {
                policy.exposed(Severity::Medium)
            };
            report.add(
                Finding::new(severity, FindingKind::ServerOpen)
                    .at(self.clients.first_open())
                    .option("allow"),
            );
        } else if is_serving {
            let kind = FindingKind::ServerLimited;
            self.clients.listed.report(Severity::Info, kind, report);
        }
        let severity = if is_serving {
            Severity::Low
        } else {
            Severity::Info
        };
        settings.report("local", severity, FindingKind::LocalClock, report);
        settings.report("broadcast", Severity::Low, FindingKind::BroadcastServer, report);
        settings.report("ntpsigndsocket", Severity::Low, FindingKind::SignedReplies, report);

        if self.is_monitoring_off {
            return;
        }
        let bound = self.monitoring.iter().flatten().next().copied();
        let is_open = self
            .monitoring
            .iter()
            .zip(&self.monitors.broad)
            .any(|(bound, allowed)| bound.is_some() && allowed.is_some());
        let is_allowed = !self.monitors.is_empty();
        if bound.is_some() && is_allowed {
            let severity = if is_open {
                policy.exposed(Severity::Medium)
            } else {
                Severity::Low
            };
            report.add(
                Finding::new(severity, FindingKind::MonitoringOpen)
                    .at(bound)
                    .option("bindcmdaddress"),
            );
            settings.report("opencommands", Severity::Low, FindingKind::MoreCommands, report);
        } else if let Some(place) = bound {
            report.add(
                Finding::new(Severity::Low, FindingKind::MonitoringHalf)
                    .at(Some(place))
                    .option("bindcmdaddress"),
            );
        } else if is_allowed {
            settings.report("cmdallow", Severity::Low, FindingKind::MonitoringHalf, report);
        }
    }
}

fn judge_system(settings: &Settings, is_root: Option<bool>, report: &mut dyn Report) {
    match is_root {
        Some(true) => settings.report("user", Severity::Medium, FindingKind::RunsAsRoot, report),
        Some(false) => {}
        None => report.add(Finding::new(Severity::Info, FindingKind::UserUnknown).option("user")),
    }
    settings.report("mailonchange", Severity::Info, FindingKind::ProgramRuns, report);
    let severity = settings.policy().further_file();
    for name in ["include", "confdir", "sourcedir"] {
        settings.report(name, severity, FindingKind::ConfigurationNotSeen, report);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLACE: Place = Place { file: 0, line: 1 };

    /// Whether IPv4 and IPv6 are open after these rules, and whether some are listed.
    fn access(rules: &[&str]) -> (bool, bool, bool) {
        let mut access = Access::NONE;
        for rule in rules {
            let mut words = text::words(rule.as_bytes());
            let is_allowed = words.next() == Some(b"allow".as_slice());
            assert!(access.follow(PLACE, "allow", words, is_allowed), "{rule}");
        }
        let [v4, v6] = access.broad;
        (v4.is_some(), v6.is_some(), !access.listed.is_empty())
    }

    #[test]
    fn access_rules() {
        let cases: &[(&[&str], (bool, bool, bool))] = &[
            (&["allow"], (true, true, false)),
            (&["allow all"], (true, true, false)),
            (&["allow 0/0"], (true, false, false)),
            (&["allow ::/0"], (false, true, false)),
            (&["allow 0/1", "allow 128/1"], (true, false, false)),
            (&["allow 192.0.2"], (false, false, true)),
            (&["allow a.example"], (false, false, true)),
            (&["allow 127.0.0.1"], (false, false, false)),
            (&["allow", "deny"], (false, false, false)),
            (&["deny", "allow"], (true, true, false)),
            (&["allow", "deny 0/0"], (false, true, false)),
            // The narrower rule wins without `all`.
            (&["allow 0/1", "deny"], (true, false, false)),
            (&["allow 0/1", "deny 0/0"], (true, false, false)),
            (&["allow 0/1", "allow", "deny"], (true, false, false)),
            (&["allow 0/1", "deny all 0/0"], (false, false, false)),
            (&["allow 0/1", "allow 192.0.2.1", "deny all"], (false, false, false)),
            (&["allow", "deny 192.0.2.0/24"], (true, true, false)),
        ];
        for (rules, expected) in cases {
            assert_eq!(access(rules), *expected, "{rules:?}");
        }
        let mut access = Access::NONE;
        assert!(!access.follow(PLACE, "allow", text::words(b"192.0.2.0/33"), true));
        assert!(!access.is_empty());
    }
}
