//! `ntp.conf` of ntpd and NTPsec.

use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};
use crate::policy::{Policy, Program, Version};
use crate::reader;
use crate::sources::{Minimum, Mix, Protection, Sources, LARGEST_LIMIT, POOL};
use crate::tables::Settings;
use crate::text::{self, Words};

/// Different key numbers that are compared with `trustedkey`.
const MAX_KEYS: usize = 16;

/// Default of `tos maxdist`, in thousandths of a second.
const MAX_DISTANCE: i64 = 1500;

// Flags of `restrict`.
const IGNORE: u16 = 1;
const LIMITED: u16 = 1 << 1;
const NO_MODIFY: u16 = 1 << 2;
const NO_PEER: u16 = 1 << 3;
const NO_QUERY: u16 = 1 << 4;
const NO_SERVE: u16 = 1 << 5;
const NO_TRAP: u16 = 1 << 6;
const NO_TRUST: u16 = 1 << 7;
const SIGNED: u16 = 1 << 8;
/// The line only holds for packets from port 123.
const ONE_PORT: u16 = 1 << 9;
/// What `ignore` includes.
const EVERYTHING: u16 =
    IGNORE | LIMITED | NO_MODIFY | NO_PEER | NO_QUERY | NO_SERVE | NO_TRAP | NO_TRUST;
/// Flags that are known and not judged.
const OTHER: u16 = 0;

const FLAGS: [(&[u8], u16); 16] = [
    (b"flake", OTHER),
    (b"ignore", IGNORE),
    (b"kod", OTHER),
    (b"limited", LIMITED),
    (b"lowpriotrap", OTHER),
    (b"mssntp", SIGNED),
    (b"noepeer", OTHER),
    (b"nomodify", NO_MODIFY),
    (b"nomrulist", OTHER),
    (b"nopeer", NO_PEER),
    (b"noquery", NO_QUERY),
    (b"noserve", NO_SERVE),
    (b"notrap", NO_TRAP),
    (b"notrust", NO_TRUST),
    (b"ntpport", ONE_PORT),
    (b"version", OTHER),
];

/// Names of `tinker` and `tos`. Each is followed by a number.
const NUMBERS: [&[u8]; 22] = [
    b"allan",
    b"basedate",
    b"bcpollbstep",
    b"beacon",
    b"ceiling",
    b"cohort",
    b"dispersion",
    b"floor",
    b"freq",
    b"huffpuff",
    b"maxclock",
    b"maxdist",
    b"minclock",
    b"mindist",
    b"minsane",
    b"orphan",
    b"orphanwait",
    b"panic",
    b"step",
    b"stepback",
    b"stepfwd",
    b"stepout",
];

/// Switches of `enable` and `disable` without a finding.
const SWITCHES: [&[u8]; 8] = [
    b"calibrate",
    b"kernel",
    b"monitor",
    b"peer_clear_digest_early",
    b"stats",
    b"unpeer_crypto_early",
    b"unpeer_crypto_nak_early",
    b"unpeer_digest_early",
];

/// Whom a line with `restrict` is about.
enum Target {
    /// Everybody with IPv4, with IPv6.
    Everybody([bool; 2]),
    /// So many addresses that it makes no difference, for example a half of all.
    Broad([bool; 2]),
    /// The time sources.
    Sources,
    Loopback,
    Listed,
}

#[derive(Clone, Copy)]
struct Restriction {
    place: Option<Place>,
    flags: u16,
}

struct State {
    program: Program,
    sources: Sources,
    /// Key numbers of sources, with the first place of each.
    keys: [Option<(u32, Place)>; MAX_KEYS],
    many_keys: Tally,
    /// `restrict default`, for IPv4 and IPv6.
    defaults: [Option<Restriction>; 2],
    /// Lines for a very large part of all addresses, or for everybody at one port.
    broad: [Option<Restriction>; 2],
    /// Lines for everybody at port 123.
    one_port: [Option<Restriction>; 2],
    /// Flags that `unrestrict default` takes away.
    withdrawn: [u16; 2],
    /// `restrict source`.
    for_sources: Option<Restriction>,
    /// Addresses with rules of their own that let time through.
    has_exceptions: bool,
    /// Whether there is a line with `server` or `peer`.
    has_server: bool,
    pool: Option<Place>,
    queries: Tally,
    signed: Tally,
    autokey: Tally,
    broadcast_client: Tally,
    broadcast_server: Tally,
    certificates: Tally,
    local_clock: Tally,
    not_judged: Tally,
    auth_off: Tally,
    clock_off: Tally,
    mode_seven: Tally,
    panic_off: Option<Place>,
    distance: Option<Place>,
    /// Values of `tos minsane`.
    minimum: Option<Minimum>,
    /// Places of `step`, `stepback` and `stepfwd` with the value 0.
    no_step: [Option<Place>; 3],
}

pub(crate) fn audit(files: &[&[u8]], policy: &Policy, report: &mut dyn Report) {
    let mut settings = Settings::new(*policy);
    let mut state = State {
        program: policy.program(),
        sources: Sources::NONE,
        keys: [None; MAX_KEYS],
        many_keys: Tally::NONE,
        defaults: [None; 2],
        broad: [None; 2],
        one_port: [None; 2],
        withdrawn: [0; 2],
        for_sources: None,
        has_exceptions: false,
        has_server: false,
        pool: None,
        queries: Tally::NONE,
        signed: Tally::NONE,
        autokey: Tally::NONE,
        broadcast_client: Tally::NONE,
        broadcast_server: Tally::NONE,
        certificates: Tally::NONE,
        local_clock: Tally::NONE,
        not_judged: Tally::NONE,
        auth_off: Tally::NONE,
        clock_off: Tally::NONE,
        mode_seven: Tally::NONE,
        panic_off: None,
        distance: None,
        minimum: None,
        no_step: [None; 3],
    };
    for (place, line) in reader::contents(files, policy.program()) {
        let mut words = text::words(line);
        let Some(name) = words.next() else {
            continue;
        };
        // The manual of ntp.org also has `logconfig=syncstatus`.
        let name = if name.starts_with(b"logconfig=") {
            b"logconfig".as_slice()
        } else {
            name
        };
        let Some(name) = settings.find(place, name, words.clone(), report) else {
            continue;
        };
        state.line(&mut settings, place, name, words, report);
    }
    settings.report_newer(report);
    state.judge_sources(files, &settings, report);
    state.judge_clock(&settings, report);
    state.judge_services(&settings, report);
}

/// Whether the word asks for one of the two address families, and for which.
fn family(word: &[u8]) -> Option<[bool; 2]> {
    match word {
        b"-4" | b"--ipv4" => Some([true, false]),
        b"-6" | b"--ipv6" => Some([false, true]),
        _ => None,
    }
}

/// Skips words that choose an address family, and returns the next one.
fn address<'a>(words: &mut Words<'a>) -> Option<&'a [u8]> {
    words.find(|word| family(word).is_none())
}

/// Whom the words after `restrict` are about. `None` if that cannot be read.
fn target(
    subject: &[u8],
    mask: Option<&[u8]>,
    families: [bool; 2],
    program: Program,
) -> Option<Target> {
    match subject {
        b"default" => return Some(Target::Everybody(families)),
        b"source" => return Some(Target::Sources),
        b"" => return None,
        // Only NTPsec documents `address/length`.
        _ if subject.contains(&b'/') && program == Program::Ntpd => return None,
        _ => {}
    }
    let network = match mask {
        Some(mask) => text::masked(subject, mask)?,
        None => match text::network(subject) {
            Some(network) => network,
            // A name stands for one address.
            None => return (!subject.contains(&b'/')).then_some(Target::Listed),
        },
    };
    let families = [!network.is_v6(), network.is_v6()];
    Some(if network.length == 0 {
        Target::Everybody(families)
    } else if network.is_broad() {
        Target::Broad(families)
    } else if network.is_loopback() {
        Target::Loopback
    } else {
        Target::Listed
    })
}

/// Notes a line that holds for a large part of all packets.
fn note(slots: &mut [Option<Restriction>; 2], place: Place, flags: u16, families: [bool; 2]) {
    for (slot, is_meant) in slots.iter_mut().zip(families) {
        if is_meant {
            let known = slot.map_or(u16::MAX, |restriction| restriction.flags);
            *slot = Some(Restriction {
                place: Some(place),
                flags: known & flags,
            });
        }
    }
}

/// Single numbers and ranges such as `(1 ... 9)` in a line.
fn ranges(line: &[u8]) -> impl Iterator<Item = (u32, u32)> + '_ {
    let mut rest = line;
    core::iter::from_fn(move || {
        let mut start = None;
        let mut is_range = false;
        loop {
            let at = rest
                .iter()
                .position(|byte| byte.is_ascii_digit() || matches!(byte, b'(' | b')'));
            let from = rest.get(at?..)?;
            let digits = from.iter().take_while(|byte| byte.is_ascii_digit()).count();
            let (word, after) = from.split_at_checked(digits.max(1))?;
            rest = after;
            match word {
                b"(" => {
                    is_range = true;
                    start = None;
                }
                b")" => is_range = false,
                _ => {
                    let number = text::number(word).unwrap_or(0);
                    match start {
                        _ if !is_range => return Some((number, number)),
                        None => start = Some(number),
                        Some(start) => return Some((start, number)),
                    }
                }
            }
        }
    })
}

impl State {
    fn line(
        &mut self,
        settings: &mut Settings,
        place: Place,
        name: &'static str,
        mut words: Words<'_>,
        report: &mut dyn Report,
    ) {
        let finding = |severity, kind| Finding::new(severity, kind).at(Some(place)).option(name);
        let mut is_understood = true;
        match name {
            "server" | "peer" | "pool" | "manycastclient" | "refclock" => {
                self.source(settings, place, name, words, report);
            }
            "restrict" | "unrestrict" => {
                is_understood = self.restrict(place, name, words, report);
            }
            "enable" | "disable" => {
                let is_on = name == "enable";
                let mut is_known = true;
                for word in words {
                    is_known &= self.switch(place, name, word, is_on);
                }
                if !is_known {
                    report.add(finding(Severity::Medium, FindingKind::WordUnknown));
                }
            }
            "tinker" | "tos" => is_understood = self.numbers(place, words),
            "nts" => self.nts(place, words, report),
            "crypto" => {
                self.autokey.add(place, name);
                if words.any(|word| word == b"pw") && words.next().is_some() {
                    report.add(finding(Severity::Medium, FindingKind::SecretInText));
                }
            }
            "broadcastclient" | "multicastclient" => self.broadcast_client.add(place, name),
            "broadcast" | "manycastserver" => self.broadcast_server.add(place, name),
            "delrestrict" | "unpeer" => self.not_judged.add(place, name),
            "includefile" => {
                let severity = settings.policy().further_file();
                report.add(finding(severity, FindingKind::ConfigurationNotSeen));
                let path = words.next().unwrap_or_default();
                reader::check_path(path, place, name, Severity::High, report);
            }
            "keys" | "keysdir" => {
                let path = words.next().unwrap_or_default();
                reader::check_path(path, place, name, Severity::High, report);
            }
            "driftfile" | "leapfile" | "logfile" | "pidfile" | "saveconfigdir" | "statsdir" => {
                let path = words.next().unwrap_or_default();
                reader::check_path(path, place, name, Severity::Medium, report);
            }
            _ => {}
        }
        if !is_understood {
            report.add(finding(Severity::Medium, FindingKind::ValueMalformed));
        }
    }

    /// Follows a line that names a time source.
    fn source(
        &mut self,
        settings: &mut Settings,
        place: Place,
        name: &'static str,
        mut words: Words<'_>,
        report: &mut dyn Report,
    ) {
        let finding = |severity, kind| Finding::new(severity, kind).at(Some(place)).option(name);
        let Some(host) = address(&mut words) else {
            report.add(finding(Severity::Medium, FindingKind::ValueMissing));
            return;
        };
        if name == "refclock" {
            let kind = match host {
                b"local" => 1,
                b"pps" => 22,
                b"shm" => 28,
                _ => 0,
            };
            self.clock(settings, place, name, (kind, 0), words, report);
            return;
        }
        let old_style = text::network(host).map(|network| network.address);
        if let Some(core::net::IpAddr::V4(address)) = old_style {
            if let [127, 127, kind, unit] = address.octets() {
                self.clock(settings, place, name, (kind, unit), words, report);
                return;
            }
        }

        let mut protection = Protection::None;
        let mut is_used = true;
        let mut is_trusted = false;
        let mut is_unknown = false;
        while let Some(word) = words.next() {
            let Some(option) = settings.source_option(place, word, report) else {
                is_unknown = true;
                continue;
            };
            let value = if option.has_value() { words.next() } else { None };
            if option.has_value() && value.is_none() {
                report.add(finding(Severity::Medium, FindingKind::ValueMissing));
                continue;
            }
            match option.name {
                // The manual lists no key for a pool.
                "key" if name == "pool" => {
                    report.add(finding(Severity::Medium, FindingKind::WithoutEffect));
                }
                "key" => match value.and_then(text::number) {
                    Some(key @ 1..=0xFFFF) => {
                        protection = Protection::Good;
                        self.sources.keyed.add(place, name);
                        self.remember_key(key, place);
                    }
                    _ => report.add(finding(Severity::Medium, FindingKind::ValueMalformed)),
                },
                "autokey" => {
                    self.autokey.add(place, name);
                    protection = Protection::Weak;
                }
                "nts" if protection != Protection::Weak => protection = Protection::Good,
                "noval" => {
                    self.certificates.add(place, name);
                    protection = Protection::Weak;
                }
                "ca" => {
                    let path = value.unwrap_or_default();
                    reader::check_path(path, place, name, Severity::High, report);
                }
                "noselect" => is_used = false,
                "true" => is_trusted = true,
                _ => {}
            }
        }
        if is_unknown {
            report.add(finding(Severity::Medium, FindingKind::WordUnknown));
        }
        if name == "manycastclient" {
            if protection == Protection::None {
                self.broadcast_client.add(place, name);
            }
            return;
        }
        // In NTPsec, `peer` means `server`.
        if name == "peer" && self.program == Program::Ntpd && protection == Protection::None {
            report.add(finding(Severity::Medium, FindingKind::PeerOpen));
        }
        if name == "pool" {
            self.pool = self.pool.or(Some(place));
        } else {
            self.has_server = true;
        }
        if !is_used {
            return;
        }
        let servers = if name == "pool" { POOL } else { 1 };
        self.sources.add(place, name, protection, servers);
        if is_trusted {
            let severity = if protection == Protection::Good {
                Severity::Low
            } else {
                Severity::Medium
            };
            report.add(finding(severity, FindingKind::SourceTrusted));
        }
    }

    fn remember_key(&mut self, key: u32, place: Place) {
        for slot in &mut self.keys {
            match slot {
                Some((known, _)) if *known == key => return,
                Some(_) => {}
                None => {
                    *slot = Some((key, place));
                    return;
                }
            }
        }
        self.many_keys.add_line(place);
    }

    /// Follows `server 127.127.kind.unit ...`, and `refclock` of NTPsec, which has the
    /// unit among the options.
    fn clock(
        &mut self,
        settings: &mut Settings,
        place: Place,
        name: &'static str,
        (kind, unit): (u8, u8),
        mut words: Words<'_>,
        report: &mut dyn Report,
    ) {
        let finding = |kind| Finding::new(Severity::Medium, kind).at(Some(place)).option(name);
        let mut unit = u32::from(unit);
        let mut mode = 0;
        let mut is_used = true;
        let mut is_unknown = false;
        while let Some(word) = words.next() {
            let option = if name == "refclock" {
                settings.clock_option(place, word, report)
            } else {
                settings.source_option(place, word, report)
            };
            let Some(option) = option else {
                is_unknown = true;
                continue;
            };
            let value = if option.has_value() { words.next() } else { None };
            if option.has_value() && value.is_none() {
                report.add(finding(FindingKind::ValueMissing));
            }
            let number = value.and_then(text::number);
            match option.name {
                // A number that cannot be read is judged like the worse case.
                "unit" => unit = number.unwrap_or(u32::MAX),
                "mode" => mode = number.unwrap_or(0),
                "noselect" => is_used = false,
                _ => {}
            }
        }
        if is_unknown {
            report.add(finding(FindingKind::WordUnknown));
        }
        match kind {
            _ if !is_used => {}
            1 => self.local_clock.add(place, name),
            // Pulses alone do not tell the time.
            22 => {}
            _ => self.sources.add_clock(place, name),
        }
        // Units 0 and 1 belong to the owner alone, others only with bit 0 of the mode.
        if kind == 28 && unit >= 2 && mode & 1 == 0 {
            report.add(finding(FindingKind::SharedMemory));
        }
    }

    /// Follows one word of `enable` or `disable`. The answer is `false` if it is not
    /// known.
    fn switch(&mut self, place: Place, name: &'static str, word: &[u8], is_on: bool) -> bool {
        let is_ntpd = self.program == Program::Ntpd;
        match word {
            b"auth" if !is_on => self.auth_off.add(place, name),
            b"ntp" if !is_on => self.clock_off.add(place, name),
            b"bclient" if is_ntpd && is_on => self.broadcast_client.add(place, name),
            b"mode7" if is_ntpd && is_on => self.mode_seven.add(place, name),
            b"auth" | b"ntp" => {}
            b"bclient" | b"mode7" => return is_ntpd,
            _ => return SWITCHES.contains(&word),
        }
        true
    }

    /// Follows `tinker` and `tos`. The answer is `false` if a part cannot be judged.
    fn numbers(&mut self, place: Place, mut words: Words<'_>) -> bool {
        let mut is_understood = true;
        while let Some(name) = words.next() {
            let value = words.next();
            let number = value.and_then(text::thousandths);
            is_understood &= NUMBERS.contains(&name)
                && match name {
                    // Can be a date.
                    b"basedate" => value.is_some(),
                    _ => number.is_some(),
                };
            let is_zero = number == Some(0);
            match name {
                // Years are no limit.
                b"panic" if is_zero || number.is_some_and(|limit| limit > LARGEST_LIMIT) => {
                    self.panic_off = Some(place);
                }
                b"step" if is_zero => self.no_step[0] = Some(place),
                b"stepback" if is_zero => self.no_step[1] = Some(place),
                b"stepfwd" if is_zero => self.no_step[2] = Some(place),
                b"maxdist" if number.is_some_and(|limit| limit > MAX_DISTANCE) => {
                    self.distance = Some(place);
                }
                b"minsane" => {
                    if let Some(number) = value.and_then(text::number) {
                        let known = self.minimum;
                        self.minimum = Some(Minimum {
                            place: Some(place),
                            smallest: known.map_or(number, |known| known.smallest.min(number)),
                            largest: known.map_or(number, |known| known.largest.max(number)),
                        });
                    }
                }
                b"orphan" if number.is_some_and(|stratum| stratum < 16_000) => {
                    self.local_clock.add(place, "tos");
                }
                _ => {}
            }
        }
        is_understood
    }

    /// Follows `nts` of NTPsec.
    fn nts(&mut self, place: Place, mut words: Words<'_>, report: &mut dyn Report) {
        let finding = |severity, kind| Finding::new(severity, kind).at(Some(place)).option("nts");
        while let Some(word) = words.next() {
            match word {
                b"enable" | b"disable" | b"tlscipherserverpreference" => continue,
                b"aead" | b"ca" | b"cert" | b"cookie" | b"key" | b"maxtls" | b"mintls"
                | b"port" | b"tlsciphersuites" | b"tlsecdhcurves" => {}
                _ => {
                    report.add(finding(Severity::Medium, FindingKind::WordUnknown));
                    continue;
                }
            }
            let Some(value) = words.next() else {
                report.add(finding(Severity::Medium, FindingKind::ValueMissing));
                return;
            };
            match word {
                b"ca" | b"cookie" | b"key" => {
                    reader::check_path(value, place, "nts", Severity::High, report);
                }
                b"cert" => reader::check_path(value, place, "nts", Severity::Medium, report),
                b"mintls" | b"maxtls" if text::unquoted(value) != b"TLS1.3" => {
                    report.add(finding(Severity::Low, FindingKind::TlsOld));
                }
                b"tlsciphersuites" | b"tlsecdhcurves"
                    if value.windows(4).any(|part| part == b"NULL") =>
                {
                    self.certificates.add(place, "nts");
                }
                _ => {}
            }
        }
    }

    /// Follows `restrict` and `unrestrict`. The answer is `false` if the address
    /// cannot be judged.
    fn restrict(
        &mut self,
        place: Place,
        name: &'static str,
        mut words: Words<'_>,
        report: &mut dyn Report,
    ) -> bool {
        let is_added = name == "restrict";
        let mut families = [true; 2];
        let mut subject = None;
        let mut mask = None;
        let mut flags = 0_u16;
        let mut is_unknown = false;
        while let Some(word) = words.next() {
            if let Some(chosen) = family(word) {
                families = chosen;
            } else if subject.is_none() {
                subject = Some(word);
            } else if word == b"mask" {
                mask = words.next();
            } else if word == b"ippeerlimit" || word == b"serverresponse" {
                words.next();
            } else if let Some((_, flag)) = FLAGS.iter().find(|(known, _)| *known == word) {
                flags |= flag;
            } else {
                is_unknown = true;
            }
        }
        if is_unknown {
            report.add(
                Finding::new(Severity::Medium, FindingKind::WordUnknown)
                    .at(Some(place))
                    .option(name),
            );
        }
        let Some(target) = target(subject.unwrap_or_default(), mask, families, self.program)
        else {
            return false;
        };
        if is_added && flags & SIGNED != 0 {
            self.signed.add(place, name);
        }
        if is_added && flags & IGNORE != 0 {
            flags |= EVERYTHING;
        }
        match target {
            // Restricts nothing for other ports, but can open what is closed.
            Target::Everybody(families) if is_added && flags & ONE_PORT != 0 => {
                note(&mut self.broad, place, flags, families);
                note(&mut self.one_port, place, flags, families);
            }
            Target::Everybody(families) => {
                let slots = self.defaults.iter_mut().zip(&mut self.withdrawn);
                for ((slot, withdrawn), is_meant) in slots.zip(families) {
                    if !is_meant {
                        continue;
                    }
                    if !is_added {
                        *withdrawn |= flags;
                        continue;
                    }
                    let known = slot.map(|restriction| restriction.flags);
                    let flags = match known {
                        None => flags,
                        // NTPsec adds up the flags of lines for the same address.
                        Some(known) if self.program == Program::Ntpsec => known | flags,
                        // Otherwise it is not documented, and the worse one is assumed.
                        Some(known) => known & flags,
                    };
                    *slot = Some(Restriction {
                        place: Some(place),
                        flags,
                    });
                }
            }
            _ if !is_added => self.not_judged.add(place, name),
            Target::Sources => {
                let known = self.for_sources.map_or(u16::MAX, |known| known.flags);
                self.for_sources = Some(Restriction {
                    place: Some(place),
                    flags: known & flags,
                });
                if flags & (IGNORE | NO_QUERY) == 0 {
                    self.queries.add(place, name);
                }
            }
            Target::Broad(families) => note(&mut self.broad, place, flags, families),
            Target::Loopback => {}
            Target::Listed => {
                self.has_exceptions |= flags & (IGNORE | NO_SERVE) == 0;
                if flags & (IGNORE | NO_QUERY) == 0 {
                    self.queries.add(place, name);
                }
            }
        }
        true
    }

    /// The flags that hold for everybody, for IPv4 and IPv6.
    fn restrictions(&self, policy: &Policy) -> [Restriction; 2] {
        // The manual of NTPsec 1.1.3 still says that there are none.
        let built_in = if policy.is_at_least(Version::new(1, 2, 0))
            && self.program == Program::Ntpsec
        {
            NO_QUERY | LIMITED
        } else {
            0
        };
        let [v4, v6] = self.defaults;
        let [broad_v4, broad_v6] = self.broad;
        let [without_v4, without_v6] = self.withdrawn;
        let combine = |given: Option<Restriction>, broad: Option<Restriction>, withdrawn: u16| {
            let flags = (built_in | given.map_or(0, |given| given.flags)) & !withdrawn;
            match broad {
                // The more specific line counts for its part.
                Some(broad) if flags & !broad.flags != 0 => Restriction {
                    place: broad.place,
                    flags: flags & broad.flags,
                },
                _ => Restriction {
                    place: given.and_then(|given| given.place),
                    flags,
                },
            }
        };
        [
            combine(v4, broad_v4, without_v4),
            combine(v6, broad_v6, without_v6),
        ]
    }

    /// First place of a key number that is not in any `trustedkey` line.
    fn untrusted_key(&self, files: &[&[u8]]) -> Option<Place> {
        let mut keys = self.keys;
        for (_, line) in reader::contents(files, self.program) {
            let mut words = text::words(line);
            if words.next() != Some(b"trustedkey".as_slice()) {
                continue;
            }
            for (low, high) in ranges(line) {
                for slot in &mut keys {
                    if slot.is_some_and(|(key, _)| (low..=high).contains(&key)) {
                        *slot = None;
                    }
                }
            }
        }
        let first = keys.iter().flatten().next();
        first.map(|(_, place)| *place)
    }

    fn judge_sources(&self, files: &[&[u8]], settings: &Settings, report: &mut dyn Report) {
        // Sources without authentication count like the others.
        let mix = Mix::Ignored;
        // Servers that announce themselves are sources, too.
        if !self.sources.is_empty() || self.broadcast_client.is_empty() {
            let minimum = self.minimum.unwrap_or(Minimum::DEFAULT);
            self.sources.report(mix, minimum, report);
        }
        let medium = Severity::Medium;
        if !settings.has("keys") {
            self.sources.keyed.report(medium, FindingKind::KeyUnusable, report);
        } else if let Some(place) = self.untrusted_key(files) {
            report.add(
                Finding::new(medium, FindingKind::KeyUnusable)
                    .at(Some(place))
                    .option("trustedkey"),
            );
        }
        self.many_keys.report(Severity::Low, FindingKind::TooManyKeys, report);
        self.autokey.report(medium, FindingKind::Autokey, report);
        self.certificates.report(medium, FindingKind::CertificateUnchecked, report);
        self.broadcast_client.report(medium, FindingKind::BroadcastClient, report);
        // NTPsec has no associations that others start.
        let severity = if self.program == Program::Ntpd {
            settings.policy().exposed(Severity::High)
        } else {
            medium
        };
        self.auth_off.report(severity, FindingKind::AuthenticationOff, report);
        if self.distance.is_some() {
            report.add(
                Finding::new(Severity::Low, FindingKind::RootDistance)
                    .at(self.distance)
                    .option("tos"),
            );
        }
        self.not_judged.report(Severity::Low, FindingKind::NotJudged, report);
    }

    fn judge_clock(&self, settings: &Settings, report: &mut dyn Report) {
        self.clock_off.report(Severity::Low, FindingKind::ClockNotSet, report);
        let policy = settings.policy();
        let after_start = policy.after_start();
        let mut add = |severity, kind, place| {
            report.add(Finding::new(severity, kind).at(place).option("tinker"));
        };
        if self.panic_off.is_some() {
            let severity = if self.sources.is_protected(Mix::Ignored) {
                Severity::Low
            } else {
                Severity::Medium
            };
            add(severity, FindingKind::StepAnytime, self.panic_off);
        } else {
            match (policy.large_first_step(), after_start) {
                (Some(true), _) => add(Severity::Info, FindingKind::StepFirst, None),
                (Some(false), Some(severity)) => add(severity, FindingKind::GivesUp, None),
                // It is not known whether ntpd is started with `-g`.
                (None, Some(_)) => add(Severity::Low, FindingKind::GivesUp, None),
                (_, None) => {}
            }
        }
        let [step, back, forward] = self.no_step;
        let never = step.or(back.and(forward));
        if let (Some(place), Some(severity)) = (never, after_start) {
            add(severity, FindingKind::NoStep, Some(place));
        }
    }

    /// The restriction that refuses the answers of the sources, if there is one. Low if
    /// it holds for one address family only: which one the sources have is not known.
    fn blocks_sources(&self, restrictions: [Restriction; 2]) -> Option<(Severity, Restriction)> {
        // Answers come from port 123, and a line for this port is the more specific one.
        let [v4, v6] = restrictions;
        let [port_v4, port_v6] = self.one_port;
        let defaults = [port_v4.unwrap_or(v4), port_v6.unwrap_or(v6)];
        let by_default = |flags: u16| -> Option<(Severity, Restriction)> {
            let mut blocking = defaults.iter().filter(|given| given.flags & flags != 0);
            let first = *blocking.next()?;
            let severity = if blocking.next().is_some() {
                Severity::Medium
            } else {
                Severity::Low
            };
            Some((severity, first))
        };

        let mut closed = IGNORE | NO_SERVE;
        if self.sources.has_open() {
            // Only answers with authentication pass.
            closed |= NO_TRUST;
        }
        let has_pool = self.program == Program::Ntpd && self.pool.is_some();
        let mut found = match self.for_sources {
            // This line holds for the address of each source.
            Some(given) if given.flags & closed != 0 => Some((Severity::Medium, given)),
            Some(_) => None,
            // The listed addresses may be those of the sources.
            None if self.has_exceptions => None,
            None => by_default(closed),
        };
        if !self.has_server && !has_pool {
            found = None;
        }
        // The servers of a pool are new associations.
        let new = match self.for_sources {
            _ if !has_pool => None,
            Some(given) if given.flags & NO_PEER == 0 => None,
            Some(_) => by_default(NO_PEER),
            None => by_default(closed | NO_PEER),
        };
        match found {
            Some((Severity::Medium, _)) => found,
            _ => new.or(found),
        }
    }

    fn judge_services(&self, settings: &Settings, report: &mut dyn Report) {
        let policy = settings.policy();
        let restrictions = self.restrictions(policy);
        // The first family for which none of these flags is set.
        let without = |flags: u16| {
            restrictions
                .iter()
                .find(|restriction| restriction.flags & flags == 0)
        };
        let mut add = |severity, kind, restriction: &Restriction| {
            report.add(
                Finding::new(severity, kind)
                    .at(restriction.place)
                    .option("restrict"),
            );
        };

        let closed = IGNORE | NO_SERVE | NO_TRUST;
        let is_serving = if let Some(open) = without(closed | LIMITED) {
            add(policy.exposed(Severity::Medium), FindingKind::ServerOpen, open);
            true
        } else if let Some(limited) = without(closed) {
            add(Severity::Low, FindingKind::ServerOpen, limited);
            true
        } else {
            self.has_exceptions
        };

        let queries = without(IGNORE | NO_QUERY);
        if let Some(open) = queries {
            add(policy.exposed(Severity::High), FindingKind::QueryOpen, open);
        }
        if let Some(open) = without(IGNORE | NO_QUERY | NO_MODIFY) {
            let has_key = settings.has("controlkey")
                || (self.program == Program::Ntpd && settings.has("requestkey"));
            let severity = if has_key {
                policy.exposed(Severity::Medium)
            } else {
                Severity::Low
            };
            add(severity, FindingKind::ModifyOpen, open);
        }
        if self.program == Program::Ntpd {
            let open = without(IGNORE | NO_PEER).or_else(|| without(IGNORE | NO_QUERY | NO_TRAP));
            if let Some(open) = open {
                add(Severity::Low, FindingKind::AssociationsOpen, open);
            }
        }

        if let Some((severity, blocking)) = self.blocks_sources(restrictions) {
            add(severity, FindingKind::SourcesBlocked, &blocking);
        }

        let severity = if queries.is_some() {
            policy.exposed(Severity::High).max(Severity::Medium)
        } else {
            Severity::Medium
        };
        self.mode_seven.report(severity, FindingKind::ModeSeven, report);
        self.queries.report(Severity::Info, FindingKind::QueryNetwork, report);
        self.signed.report(Severity::Low, FindingKind::SignedReplies, report);
        self.broadcast_server.report(Severity::Low, FindingKind::BroadcastServer, report);
        let severity = if is_serving {
            Severity::Low
        } else {
            Severity::Info
        };
        self.local_clock.report(severity, FindingKind::LocalClock, report);
        if self.program == Program::Ntpd {
            settings.report("saveconfigdir", Severity::Low, FindingKind::SaveConfig, report);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn key_ranges() {
        let read = |line: &str| ranges(line.as_bytes()).collect::<Vec<_>>();
        assert_eq!(read("trustedkey 1 20"), [(1, 1), (20, 20)]);
        assert_eq!(read("trustedkey (1 ... 19) 30"), [(1, 19), (30, 30)]);
        assert_eq!(read("trustedkey (1...19)(5 ... 6)"), [(1, 19), (5, 6)]);
        assert!(read("trustedkey (").is_empty());
        assert!(read("trustedkey (3)").is_empty());
        assert_eq!(read("trustedkey 99999999999"), [(0, 0)]);
    }

    /// `d` for everybody, `b` for a large part, `s` for sources, `l` for loopback, `o`
    /// for others, `-` if it cannot be read. The digits are the families.
    fn kind(subject: &str, mask: Option<&str>, program: Program) -> &'static str {
        let mask = mask.map(str::as_bytes);
        match target(subject.as_bytes(), mask, [true, true], program) {
            Some(Target::Everybody([true, true])) => "d46",
            Some(Target::Everybody([true, false])) => "d4",
            Some(Target::Everybody(_)) => "d6",
            Some(Target::Broad([true, _])) => "b4",
            Some(Target::Broad(_)) => "b6",
            Some(Target::Sources) => "s",
            Some(Target::Loopback) => "l",
            Some(Target::Listed) => "o",
            None => "-",
        }
    }

    #[test]
    fn targets() {
        let ntpd = Program::Ntpd;
        for (subject, mask, expected) in [
            ("default", None, "d46"),
            ("source", None, "s"),
            ("0.0.0.0", Some("0.0.0.0"), "d4"),
            ("::", Some("::"), "d6"),
            ("128.0.0.0", Some("128.0.0.0"), "b4"),
            ("127.0.0.1", None, "l"),
            ("::1", None, "l"),
            ("192.0.2.0", Some("255.255.255.0"), "o"),
            ("a.example", None, "o"),
            ("192.0.2.0", Some("255.0.255.0"), "-"),
            ("0.0.0.0/0", None, "-"),
            ("", None, "-"),
        ] {
            assert_eq!(kind(subject, mask, ntpd), expected, "{subject}");
        }
        assert_eq!(kind("0.0.0.0/0", None, Program::Ntpsec), "d4");
        assert_eq!(kind("2000::/3", None, Program::Ntpsec), "b6");
        assert_eq!(kind("192.0.2.0/33", None, Program::Ntpsec), "-");
    }
}
