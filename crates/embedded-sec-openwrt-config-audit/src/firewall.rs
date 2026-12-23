//! `/etc/config/firewall`, as firewall4 reads it.

use crate::document::{Document, Entry, Flag, Value, Words};
use crate::finding::{Finding, FindingKind, Marked, Report, Severity};
use crate::policy::Policy;
use crate::ports::{Family, Ports, Protocols};
use crate::text::Text;

/// Zones that are kept.
const MAX_ZONES: usize = 16;
/// Earlier rules that a rule is compared with.
const MAX_RULES: usize = 16;
/// More open ports than this in one rule are more than a service needs. This
/// crate's own limit.
const MANY_PORTS: u32 = 1000;
/// So many ports are judged like a rule without a port. This crate's own limit.
const NEARLY_ALL_PORTS: u32 = 65_000;

/// `input`, `output` and `forward`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Accept,
    Reject,
    Drop,
}

/// firewall4 takes the first word that starts with the value, in any letter case.
fn find_word<'w>(text: Text<'_>, words: &[&'w str]) -> Option<&'w str> {
    words.iter().copied().find(|word| text.abbreviates(word))
}

fn verdict(text: Text<'_>) -> Option<Verdict> {
    match find_word(text, &["accept", "reject", "drop"]) {
        Some("accept") => Some(Verdict::Accept),
        Some("reject") => Some(Verdict::Reject),
        Some(_) => Some(Verdict::Drop),
        None => None,
    }
}

/// `None` if the value is missing. firewall4 reads an empty text as the first
/// word, `accept`.
fn policy_of(value: Value<'_>) -> Option<Verdict> {
    match value {
        Value::Missing | Value::List => None,
        Value::Empty => Some(Verdict::Accept),
        Value::Text(text) => verdict(text),
    }
}

/// How firewall4 reads an option that takes one value.
#[derive(Clone, Copy)]
enum Form {
    Flag,
    Policy,
    Family,
    /// `25/second`
    Limit,
    Number,
    RejectCode,
}

impl Form {
    /// Lists and missing or empty values are looked at elsewhere.
    fn accepts(self, value: Value<'_>) -> bool {
        let Some(text) = value.text() else {
            return true;
        };
        match self {
            Self::Flag => Words::Firewall.read(value) != Flag::Unclear,
            Self::Policy => verdict(text).is_some(),
            Self::Family => Family::read(text).is_some(),
            Self::Limit => is_limit(text),
            Self::Number => is_number(text),
            Self::RejectCode => find_word(text, REJECT_CODES).is_some(),
        }
    }
}

/// Options that make firewall4 give up a section if their value is not valid.
/// The same holds for options that it reads but no longer supports.
const FORMS: &[(&str, Form)] = &[
    ("enabled", Form::Flag),
    ("family", Form::Family),
    ("input", Form::Policy),
    ("output", Form::Policy),
    ("forward", Form::Policy),
    ("drop_invalid", Form::Flag),
    ("tcp_reject_code", Form::RejectCode),
    ("any_reject_code", Form::RejectCode),
    ("syn_flood", Form::Flag),
    ("synflood_protect", Form::Flag),
    ("synflood_rate", Form::Limit),
    ("synflood_burst", Form::Number),
    ("auto_helper", Form::Flag),
    ("flow_offloading", Form::Flag),
    ("flow_offloading_hw", Form::Flag),
    ("auto_includes", Form::Flag),
    ("tcp_syncookies", Form::Flag),
    ("tcp_ecn", Form::Number),
    ("tcp_window_scaling", Form::Flag),
    ("accept_redirects", Form::Flag),
    ("accept_source_route", Form::Flag),
    ("custom_chains", Form::Flag),
    ("disable_ipv6", Form::Flag),
    ("masq", Form::Flag),
    ("masq_allow_invalid", Form::Flag),
    ("masq6", Form::Flag),
    ("mtu_fix", Form::Flag),
    ("counter", Form::Flag),
    ("limit", Form::Limit),
    ("limit_burst", Form::Number),
    ("log_limit", Form::Limit),
    ("utc_time", Form::Flag),
    ("reflection", Form::Flag),
    ("fw4_compatible", Form::Flag),
    ("reload", Form::Flag),
];

const REJECT_CODES: &[&str] = &[
    "tcp-reset",
    "port-unreachable",
    "admin-prohibited",
    "host-unreachable",
    "no-route",
];

/// `5`, `25/second` or `10/min`, with or without `!`.
fn is_limit(text: Text<'_>) -> bool {
    let (_, text) = text.inverted();
    let (rate, unit) = match text.split_last(b'/') {
        Some((rate, unit)) => (rate, Some(unit)),
        None => (text, None),
    };
    !rate.is_empty()
        && rate.bytes().all(|byte| byte.is_ascii_digit())
        && unit.map_or(true, |unit| {
            !unit.is_empty()
                && unit.bytes().all(|byte| byte.is_ascii_lowercase())
                && find_word(unit, &["second", "minute", "hour", "day"]).is_some()
        })
}

/// Refuses only what is certainly no number, such as `yes`.
fn is_number(text: Text<'_>) -> bool {
    text.bytes().all(|byte| {
        byte.is_ascii_hexdigit() || matches!(byte, b'x' | b'X' | b'.' | b'+' | b'-' | b' ')
    })
}

/// The first option that makes firewall4 give up the section.
fn wrong_value<const N: usize>(entry: &Entry<'_, '_, N>) -> Option<&'static str> {
    entry.unexpected_list().or_else(|| {
        FORMS
            .iter()
            .find(|(name, form)| entry.takes_one(name) && !form.accepts(entry.value(name)))
            .map(|(name, _)| *name)
    })
}

const TARGETS: &[&str] = &[
    "accept",
    "reject",
    "drop",
    "notrack",
    "helper",
    "mark",
    "dscp",
    "dnat",
    "snat",
    "masquerade",
    "npt",
];

/// The `defaults` section in effect.
#[derive(Clone, Copy)]
struct Defaults {
    input: Verdict,
    output: Verdict,
    forward: Verdict,
    /// `None` without a section.
    line: Option<u32>,
}

impl Defaults {
    const MISSING: Self = Self {
        input: Verdict::Drop,
        output: Verdict::Drop,
        forward: Verdict::Drop,
        line: None,
    };

    fn accepts(self) -> bool {
        self.input == Verdict::Accept || self.forward == Verdict::Accept
    }
}

#[derive(Clone, Copy)]
struct Zone<'d, 'a, const N: usize> {
    entry: Entry<'d, 'a, N>,
    name: Text<'a>,
    outside: bool,
}

/// The zones in effect.
struct Zones<'d, 'a, const N: usize> {
    items: [Option<Zone<'d, 'a, N>>; MAX_ZONES],
    len: usize,
    /// Some zones are not here, so an unknown name may be one of them.
    incomplete: bool,
}

/// What `src` or `dest` names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Missing,
    /// `*`
    Any,
    /// Index of a zone.
    Zone(usize),
}

impl<'d, 'a, const N: usize> Zones<'d, 'a, N> {
    fn iter(&self) -> impl Iterator<Item = &Zone<'d, 'a, N>> {
        self.items.iter().flatten()
    }

    /// `None` if there is no such zone.
    fn place(&self, value: Value<'_>) -> Option<Place> {
        match value {
            Value::Missing | Value::Empty => Some(Place::Missing),
            Value::List => None,
            Value::Text(name) if name.is("*") => Some(Place::Any),
            Value::Text(name) => self
                .iter()
                .position(|zone| zone.name.same(name))
                .map(Place::Zone),
        }
    }

    fn is_outside(&self, index: usize) -> bool {
        self.items
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|zone| zone.outside)
    }

    /// Whether traffic from outside can come from here.
    fn covers_outside(&self, place: Place) -> bool {
        match place {
            Place::Missing => false,
            Place::Any => true,
            Place::Zone(index) => self.is_outside(index),
        }
    }
}

pub(crate) fn audit<const N: usize>(
    document: &Document<'_, N>,
    policy: &Policy<'_>,
    report: &mut dyn Report,
) {
    let defaults = read_defaults(document, report);
    let zones = read_zones(document, policy, report);
    judge_zones(&zones, defaults, policy, report);

    let mut rules = Rules {
        zones: &zones,
        defaults,
        policy,
        plain: [None; MAX_RULES],
        len: 0,
    };
    // Rules for all zones come first, whatever the order in the file.
    for all_zones in [true, false] {
        for entry in document.entries("rule") {
            let is_for_all = entry.value("src").text().is_some_and(|src| src.is("*"));
            if is_for_all == all_zones {
                rules.judge(&entry, report);
            }
        }
    }
    for entry in document.entries("forwarding") {
        judge_forwarding(&entry, &zones, report);
    }
    for entry in document.entries("redirect") {
        judge_redirect(&entry, &zones, policy, report);
    }
    for entry in document.entries("include") {
        if let Some(inactive) = check(&entry, None, report) {
            Marked {
                report: &mut *report,
                inactive,
            }
            .add(Finding::new(Severity::Low, FindingKind::IncludeNotJudged).at(entry.line));
        }
    }
}

/// Looks for a value that makes firewall4 skip the whole section, and reports it.
/// Otherwise returns whether the section is switched off.
///
/// Times, marks, addresses and the like are not checked.
fn check<const N: usize>(
    entry: &Entry<'_, '_, N>,
    zones: Option<&Zones<'_, '_, N>>,
    report: &mut dyn Report,
) -> Option<bool> {
    if let Some(option) = wrong_value(entry) {
        skipped(entry, option, report);
        return None;
    }
    if let Some(zones) = zones {
        let unknown = ["src", "dest"]
            .into_iter()
            .find(|name| zones.place(entry.value(name)).is_none());
        if let Some(option) = unknown {
            if zones.incomplete {
                report.add(
                    Finding::new(Severity::Medium, FindingKind::ValueUnclear)
                        .at(entry.line_of(option))
                        .option(option),
                );
            } else {
                skipped(entry, option, report);
            }
            return None;
        }
    }
    Some(Words::Firewall.read(entry.value("enabled")) == Flag::Off)
}

fn skipped<const N: usize>(
    entry: &Entry<'_, '_, N>,
    option: &'static str,
    report: &mut dyn Report,
) {
    report.add(
        Finding::new(Severity::Medium, FindingKind::SectionSkipped)
            .at(entry.line_of(option))
            .option(option),
    );
}

fn read_defaults<const N: usize>(document: &Document<'_, N>, report: &mut dyn Report) -> Defaults {
    let mut defaults = Defaults::MISSING;
    let mut first = None;
    for entry in document.entries("defaults") {
        if first.is_some() {
            report.add(
                Finding::new(Severity::Medium, FindingKind::DefaultsIgnored)
                    .at(entry.line)
                    .related(first),
            );
            continue;
        }
        first = Some(entry.line);
        if let Some(option) = wrong_value(&entry) {
            // Not skipped like other sections: firewall4 uses the result without
            // a check and ends with an error.
            report.add(
                Finding::new(Severity::High, FindingKind::DefaultsInvalid)
                    .at(entry.line_of(option))
                    .option(option),
            );
            continue;
        }
        let read = |name| policy_of(entry.value(name)).unwrap_or(Verdict::Drop);
        defaults = Defaults {
            input: read("input"),
            output: read("output"),
            forward: read("forward"),
            line: Some(entry.line),
        };
        for (is_open, option, severity, kind) in [
            (
                defaults.input == Verdict::Accept,
                "input",
                Severity::Medium,
                FindingKind::DefaultsInputAccept,
            ),
            (
                defaults.forward == Verdict::Accept,
                "forward",
                Severity::High,
                FindingKind::DefaultsForwardAccept,
            ),
        ] {
            if is_open {
                report.add(
                    Finding::new(severity, kind)
                        .at(entry.line_of(option))
                        .option(option),
                );
            }
        }
    }
    // A section that did not fit may be the one.
    if first.is_none() && !document.incomplete {
        report.add(Finding::new(Severity::Low, FindingKind::DefaultsMissing));
    }
    defaults
}

/// firewall4: a letter, `_` or `.`, then also digits, `/` and `-`.
fn is_zone_name(text: Text<'_>) -> bool {
    let mut bytes = text.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'.'))
        && bytes
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'/' | b'-'))
}

fn read_zones<'d, 'a, const N: usize>(
    document: &'d Document<'a, N>,
    policy: &Policy<'_>,
    report: &mut dyn Report,
) -> Zones<'d, 'a, N> {
    let mut zones = Zones {
        items: [None; MAX_ZONES],
        len: 0,
        incomplete: document.incomplete,
    };
    let mut any_outside = false;
    for entry in document.entries("zone") {
        let Some(is_off) = check(&entry, None, report) else {
            continue;
        };
        // A number here, but a text in rules.
        if !Form::Number.accepts(entry.value("log")) {
            skipped(&entry, "log", report);
            continue;
        }
        let blank = ["network", "device"].into_iter().find(|option| {
            let mut found = false;
            entry.elements(option, &mut |element| found |= element.inverted().1.is_empty());
            found
        });
        if let Some(option) = blank {
            skipped(&entry, option, report);
            continue;
        }
        let Some(name) = entry
            .value("name")
            .text()
            .filter(|name| is_zone_name(*name))
        else {
            skipped(&entry, "name", report);
            continue;
        };
        if is_off {
            // Its rules are skipped too, since nothing may refer to it.
            continue;
        }
        if let Some(first) = zones.iter().find(|zone| zone.name.same(name)) {
            let line = first.entry.line;
            report.add(
                Finding::new(Severity::Medium, FindingKind::ZoneRepeated)
                    .at(entry.line_of("name"))
                    .option("name")
                    .related(Some(line)),
            );
            continue;
        }
        let zone = Zone {
            entry,
            name,
            outside: is_outside_zone(&entry, name, any_outside, policy, report),
        };
        any_outside |= zone.outside;
        if let Some(slot) = zones.items.get_mut(zones.len) {
            *slot = Some(zone);
            zones.len += 1;
        } else {
            report.add(Finding::new(Severity::High, FindingKind::TooManyZones).at(entry.line));
            zones.incomplete = true;
            break;
        }
    }
    if !any_outside {
        report.add(Finding::new(
            Severity::High,
            FindingKind::OutsideZoneMissing,
        ));
    }
    zones
}

fn is_outside_zone<const N: usize>(
    entry: &Entry<'_, '_, N>,
    name: Text<'_>,
    has_earlier: bool,
    policy: &Policy<'_>,
    report: &mut dyn Report,
) -> bool {
    let mut outside = policy.is_outside(name);
    let mut has_network = false;
    let mut has_device = false;
    let mut has_exclusion = false;
    let mut excludes_outside = false;
    entry.elements("network", &mut |network| {
        let (inverted, network) = network.inverted();
        let is_outside = policy.is_outside(network);
        if inverted {
            has_exclusion = true;
            excludes_outside |= is_outside;
        } else {
            has_network = true;
            outside |= is_outside;
        }
    });
    entry.elements("device", &mut |device| {
        let (inverted, device) = device.inverted();
        has_device = true;
        outside |= !inverted && policy.is_outside_device(device);
    });
    // With exclusions only, every other network is in the zone. An earlier zone
    // for the outside comes first.
    let is_all_but = has_exclusion && !has_network && !has_device;
    outside |= is_all_but && !excludes_outside && !has_earlier;
    // Addresses are usually translated towards an outside network.
    let is_masked = ["masq", "masq6"]
        .into_iter()
        .any(|option| Words::Firewall.read(entry.value(option)) == Flag::On);
    if !outside && (has_device || has_exclusion || !has_network || is_masked) {
        report.add(Finding::new(Severity::Info, FindingKind::ZoneUnclear).at(entry.line));
    }
    outside
}

fn judge_zones<const N: usize>(
    zones: &Zones<'_, '_, N>,
    defaults: Defaults,
    policy: &Policy<'_>,
    report: &mut dyn Report,
) {
    for zone in zones.iter().filter(|zone| zone.outside) {
        for (option, default, severity, kind) in [
            (
                "input",
                defaults.input,
                Severity::High,
                FindingKind::OutsideInputAccept,
            ),
            (
                "forward",
                defaults.forward,
                Severity::Low,
                FindingKind::OutsideForwardAccept,
            ),
            (
                "output",
                defaults.output,
                Severity::Info,
                FindingKind::OutsideOutputAccept,
            ),
        ] {
            let (value, line) = zone.entry.single(option);
            let own = policy_of(value);
            if own.unwrap_or(default) == Verdict::Accept {
                // Without an own value the defaults section decides.
                let related = if own.is_none() { defaults.line } else { None };
                report.add(
                    Finding::new(severity, kind)
                        .at(line)
                        .option(option)
                        .related(related),
                );
            }
        }
        let (family, line) = zone.entry.single("family");
        if family.text().and_then(Family::read).unwrap_or(Family::Both) != Family::Both {
            report.add(
                Finding::new(
                    if defaults.accepts() {
                        Severity::High
                    } else {
                        Severity::Info
                    },
                    FindingKind::OutsideOneFamily,
                )
                .at(line)
                .option("family")
                .related(defaults.line),
            );
        }
    }

    // Without any outside zone there is a finding already.
    if zones.incomplete || !zones.iter().any(|zone| zone.outside) {
        return;
    }
    let mut missing = 0u32;
    for name in policy.outside_networks() {
        let is_listed = zones.iter().any(|zone| {
            let mut found = false;
            for option in ["network", "device"] {
                zone.entry.elements(option, &mut |element| {
                    let (inverted, element) = element.inverted();
                    found |= !inverted && element.is(name);
                });
            }
            found
        });
        if !is_listed {
            missing = missing.saturating_add(1);
        }
    }
    if missing > 0 {
        let severity = if defaults.accepts() {
            Severity::High
        } else {
            Severity::Info
        };
        report.add(
            Finding::new(severity, FindingKind::OutsideNetworkMissing)
                .counted(missing)
                .related(defaults.line),
        );
    }
}

fn judge_forwarding<const N: usize>(
    entry: &Entry<'_, '_, N>,
    zones: &Zones<'_, '_, N>,
    report: &mut dyn Report,
) {
    let Some(inactive) = check(entry, Some(zones), report) else {
        return;
    };
    let source = zones.place(entry.value("src"));
    let target = zones.place(entry.value("dest"));
    let (Some(source), Some(target)) = (source, target) else {
        return;
    };
    for (place, option) in [(source, "src"), (target, "dest")] {
        if place == Place::Missing {
            skipped(entry, option, report);
            return;
        }
    }
    if zones.covers_outside(source) {
        let severity = match target {
            // From one outside network to another.
            Place::Zone(index) if zones.is_outside(index) => Severity::Low,
            _ => Severity::High,
        };
        Marked { report, inactive }
            .add(Finding::new(severity, FindingKind::OutsideForwarding).at(entry.line));
    }
}

/// Whether a section applies to few senders only: narrow address ranges or
/// hardware addresses.
fn has_limited_sources<const N: usize>(entry: &Entry<'_, '_, N>) -> bool {
    let mut any = false;
    let mut all_narrow = true;
    entry.elements("src_ip", &mut |source| {
        any = true;
        let (inverted, source) = source.inverted();
        all_narrow &= !inverted && is_narrow(source);
    });
    let mut named = false;
    let mut all_named = true;
    entry.elements("src_mac", &mut |source| {
        named = true;
        all_named &= !source.inverted().0;
    });
    (any && all_narrow) || (named && all_named)
}

/// An address, or a range with a prefix of at least 8 bits for IPv4 and 16 for
/// IPv6. This crate's own limits. Masks in another form, and names of networks,
/// do not count as narrow.
fn is_narrow(range: Text<'_>) -> bool {
    let mut parts = range.split(|byte| byte == b'/');
    let Some(address) = parts.next().and_then(Text::address) else {
        return false;
    };
    let minimum = if address.is_ipv4() { 8 } else { 16 };
    let is_wide_open = address.is_unspecified();
    match (parts.next(), parts.next()) {
        (None, None) => !is_wide_open && !range.contains(b'/'),
        (Some(prefix), None) => prefix.number().is_some_and(|prefix| prefix >= minimum),
        _ => false,
    }
}

/// The options of a [`Plain`] rule.
const PLAIN_OPTIONS: &[&str] = &[
    "enabled",
    "name",
    "family",
    "src",
    "dest",
    "proto",
    "dest_port",
    "counter",
    "target",
];

/// A rule that only looks at zones, IP version, protocol and ports, so that it
/// can be compared.
#[derive(Clone, Copy)]
struct Plain {
    source: Place,
    target: Place,
    family: Family,
    protocols: Protocols,
    ports: Ports,
    verdict: Verdict,
    line: u32,
}

impl Plain {
    /// Whether everything that `later` applies to is decided here.
    fn covers(&self, later: &Self) -> bool {
        let same_target = self.target == later.target
            || (self.target == Place::Any && later.target != Place::Missing);
        same_target
            && (self.source == Place::Any || self.source == later.source)
            && self.family.covers(later.family)
            && self.protocols.covers(later.protocols)
            && (self.protocols.is_all() || self.ports.covers(&later.ports))
    }
}

struct Rules<'z, 'd, 'a, 'p, const N: usize> {
    zones: &'z Zones<'d, 'a, N>,
    defaults: Defaults,
    policy: &'z Policy<'p>,
    plain: [Option<Plain>; MAX_RULES],
    len: usize,
}

impl<const N: usize> Rules<'_, '_, '_, '_, N> {
    fn judge(&mut self, entry: &Entry<'_, '_, N>, report: &mut dyn Report) {
        let zones = self.zones;
        let Some(inactive) = check(entry, Some(zones), report) else {
            return;
        };
        let (target, target_line) = entry.single("target");
        let known_target = match target {
            // As for policies.
            Value::Empty => Some("accept"),
            _ => target.text().and_then(|text| find_word(text, TARGETS)),
        };
        if known_target.is_none() && !target.is_absent() {
            skipped(entry, "target", report);
            return;
        }
        let (Some(source), Some(destination)) = (
            zones.place(entry.value("src")),
            zones.place(entry.value("dest")),
        ) else {
            return;
        };
        let protocols = Protocols::read(entry);
        let ports = Ports::read(entry, "dest_port");
        let source_ports = Ports::read(entry, "src_port");
        for (ports, option) in [(&ports, "dest_port"), (&source_ports, "src_port")] {
            if !ports.is_valid() || (ports.is_present() && protocols.is_negated()) {
                skipped(entry, option, report);
                return;
            }
        }
        if !protocols.is_valid() {
            skipped(entry, "proto", report);
            return;
        }
        if protocols.is_negated() && !entry.value("icmp_type").is_absent() {
            skipped(entry, "icmp_type", report);
            return;
        }

        let mut report = Marked { report, inactive };
        if protocols.is_unclear() {
            report_protocol(entry, &mut report);
        }
        let verdict = match known_target {
            None => {
                let finding = Finding::new(Severity::Low, FindingKind::RuleWithoutTarget);
                report.add(finding.at(entry.line));
                return;
            }
            Some("accept") => Verdict::Accept,
            Some("reject") => Verdict::Reject,
            Some("drop") => Verdict::Drop,
            // Marks and the like decide nothing.
            _ => return,
        };
        // Without a source it is about what the router sends.
        if !zones.covers_outside(source) {
            if source == Place::Missing
                && destination == Place::Missing
                && verdict != Verdict::Accept
            {
                let finding = Finding::new(Severity::Low, FindingKind::RuleWithoutSource);
                report.add(finding.at(entry.line));
            }
            return;
        }
        let plain = Plain {
            source,
            target: destination,
            family: entry
                .value("family")
                .text()
                .and_then(Family::read)
                .unwrap_or(Family::Both),
            protocols,
            ports,
            verdict,
            line: entry.line,
        };
        // Somebody may delete a rule without effect, so this has to be certain.
        let is_certain = entry.is_certain(PLAIN_OPTIONS);
        let mut earlier = self.plain.iter().flatten().copied();
        let first = earlier.find(|first| is_certain && first.covers(&plain));
        if let Some(first) = first {
            let is_open = first.verdict == Verdict::Accept && verdict != Verdict::Accept;
            let severity = if is_open {
                Severity::Medium
            } else {
                Severity::Info
            };
            report.add(
                Finding::new(severity, FindingKind::RuleWithoutEffect)
                    .at(entry.line)
                    .related(Some(first.line)),
            );
            return;
        }
        if !inactive
            && is_certain
            && !protocols.is_unclear()
            && entry.has_only(PLAIN_OPTIONS)
        {
            if let Some(slot) = self.plain.get_mut(self.len) {
                *slot = Some(plain);
                self.len += 1;
            }
        }

        if verdict == Verdict::Accept {
            if destination == Place::Missing {
                self.judge_input(entry, &plain, target_line, &mut report);
            } else {
                self.judge_forward(entry, &plain, target_line, &mut report);
            }
        } else if plain.family != Family::Both && self.policy_accepts(&plain) {
            report.add(
                Finding::new(Severity::Medium, FindingKind::RuleBlocksOneFamily)
                    .at(entry.line_of("family"))
                    .option("family"),
            );
        }
    }

    /// Whether traffic that no rule decides about is accepted.
    fn policy_accepts(&self, rule: &Plain) -> bool {
        if rule.target != Place::Missing {
            return self.defaults.forward == Verdict::Accept;
        }
        self.zones
            .iter()
            .enumerate()
            .filter(|(index, zone)| {
                zone.outside && (rule.source == Place::Any || rule.source == Place::Zone(*index))
            })
            .any(|(_, zone)| {
                let own = policy_of(zone.entry.value("input"));
                own.unwrap_or(self.defaults.input) == Verdict::Accept
            })
    }

    /// An accepting rule for the router itself.
    fn judge_input(
        &self,
        entry: &Entry<'_, '_, N>,
        rule: &Plain,
        line: u32,
        report: &mut dyn Report,
    ) {
        let Some(protocol) = rule.protocols.with_ports() else {
            // ICMP, IGMP, ESP and others: not judged.
            return;
        };
        let ports = &rule.ports;
        let all = if protocol.tcp {
            Severity::High
        } else {
            Severity::Medium
        };
        let (severity, kind) = if rule.protocols.is_all() || !ports.is_present() {
            (all, FindingKind::RuleOpensAll)
        } else if protocol.tcp && self.has_management(ports) {
            (Severity::High, FindingKind::RuleOpensManagement)
        } else if !protocol.tcp && (ports.is_only(68) || ports.is_only(546)) {
            // The router's own DHCP client.
            return;
        } else if ports.count() >= NEARLY_ALL_PORTS {
            (all, FindingKind::RuleOpensAll)
        } else if ports.count() > MANY_PORTS {
            (Severity::Medium, FindingKind::RuleOpensPort)
        } else {
            (Severity::Info, FindingKind::RuleOpensPort)
        };
        report.add(Finding::new(limited(severity, entry), kind).at(line));
    }

    /// An accepting rule for traffic through the router.
    fn judge_forward(
        &self,
        entry: &Entry<'_, '_, N>,
        rule: &Plain,
        line: u32,
        report: &mut dyn Report,
    ) {
        let Some(protocol) = rule.protocols.with_ports() else {
            return;
        };
        let ports = &rule.ports;
        let to_outside =
            matches!(rule.target, Place::Zone(index) if self.zones.is_outside(index));
        let (severity, kind) = if to_outside {
            (Severity::Info, FindingKind::RuleForwards)
        } else if rule.protocols.is_all()
            || !ports.is_present()
            || ports.count() >= NEARLY_ALL_PORTS
        {
            let severity = if entry.value("dest_ip").is_absent() {
                Severity::High
            } else {
                Severity::Medium
            };
            (severity, FindingKind::RuleOpensInside)
        } else if !protocol.tcp && ports.is_only(500) {
            // IPsec key exchange with hosts inside, as shipped.
            return;
        } else if ports.count() > MANY_PORTS || (protocol.tcp && self.has_management(ports)) {
            (Severity::Medium, FindingKind::RuleForwards)
        } else {
            (Severity::Info, FindingKind::RuleForwards)
        };
        report.add(Finding::new(limited(severity, entry), kind).at(line));
    }

    fn has_management(&self, ports: &Ports) -> bool {
        has_management(self.policy, ports)
    }
}

fn has_management(policy: &Policy<'_>, ports: &Ports) -> bool {
    policy
        .management_ports()
        .iter()
        .any(|port| ports.contains(*port))
}

/// Reports a protocol that this crate cannot judge.
fn report_protocol<const N: usize>(entry: &Entry<'_, '_, N>, report: &mut dyn Report) {
    report.add(
        Finding::new(Severity::Medium, FindingKind::ValueUnclear)
            .at(entry.line_of("proto"))
            .option("proto"),
    );
}

/// Lowers the severity of an opening that applies to few senders.
fn limited<const N: usize>(severity: Severity, entry: &Entry<'_, '_, N>) -> Severity {
    if has_limited_sources(entry) {
        severity.min(Severity::Low)
    } else {
        severity
    }
}

fn judge_redirect<const N: usize>(
    entry: &Entry<'_, '_, N>,
    zones: &Zones<'_, '_, N>,
    policy: &Policy<'_>,
    report: &mut dyn Report,
) {
    let Some(inactive) = check(entry, Some(zones), report) else {
        return;
    };
    if let Some(text) = entry.value("target").text() {
        match find_word(text, TARGETS) {
            None => return skipped(entry, "target", report),
            // Changes the sender's address of outgoing traffic.
            Some("snat") => return,
            Some(_) => {}
        }
    }
    let Some(Place::Zone(source)) = zones.place(entry.value("src")) else {
        return skipped(entry, "src", report);
    };
    let protocols = Protocols::read_redirect(entry);
    if !protocols.is_valid() {
        return skipped(entry, "proto", report);
    }
    let outside_ports = Ports::read_single(entry, "src_dport");
    let inside_ports = Ports::read_single(entry, "dest_port");
    for (ports, option) in [(&outside_ports, "src_dport"), (&inside_ports, "dest_port")] {
        if !ports.is_valid() {
            return skipped(entry, option, report);
        }
    }
    let host = entry.value("dest_ip").text();
    if host.is_some_and(|host| host.inverted().0) {
        return skipped(entry, "dest_ip", report);
    }
    let mut report = Marked { report, inactive };
    if protocols.is_unclear() {
        report_protocol(entry, &mut report);
    }
    if !zones.is_outside(source) {
        return;
    }
    let Some(protocol) = protocols.with_ports() else {
        return;
    };
    let ports = if inside_ports.is_present() {
        inside_ports
    } else {
        outside_ports
    };
    let (severity, kind) = if protocols.is_all() || !ports.is_present() {
        // Without a host the router itself is the target.
        let severity = if host.is_none() {
            Severity::High
        } else {
            Severity::Medium
        };
        (severity, FindingKind::RedirectAllPorts)
    } else if protocol.tcp && has_management(policy, &ports) {
        let severity = if host.is_none() {
            Severity::High
        } else {
            Severity::Medium
        };
        (severity, FindingKind::RedirectToManagement)
    } else if ports.count() > MANY_PORTS {
        (Severity::Medium, FindingKind::RedirectPort)
    } else {
        (Severity::Info, FindingKind::RedirectPort)
    };
    // Without `src_dport` everything that arrives is sent to that one port.
    let severity = if outside_ports.is_present() {
        severity
    } else {
        severity.max(Severity::Medium)
    };
    report.add(Finding::new(limited(severity, entry), kind).at(entry.line));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(raw: &str) -> Text<'_> {
        Text::scan(raw.as_bytes()).text
    }

    #[test]
    fn abbreviated_words() {
        assert!(verdict(text("a")) == Some(Verdict::Accept));
        assert!(verdict(text("REJ")) == Some(Verdict::Reject));
        assert!(verdict(text("Drop")) == Some(Verdict::Drop));
        assert!(policy_of(Value::Empty) == Some(Verdict::Accept));
        assert!(policy_of(Value::Missing).is_none());
        assert!(verdict(text("allow")).is_none() && verdict(text("accepted")).is_none());
        assert_eq!(find_word(text("D"), TARGETS), Some("drop"));
        assert_eq!(find_word(text("dn"), TARGETS), Some("dnat"));
    }

    #[test]
    fn zone_names() {
        assert!(is_zone_name(text("wan")) && is_zone_name(text("_a-1/b.c")));
        assert!(!is_zone_name(text("1a")) && !is_zone_name(text("a b")));
        assert!(!is_zone_name(text("'a b'")) && !is_zone_name(text("''")));
    }

    #[test]
    fn limits_and_numbers() {
        for (limit, expected) in [
            ("5", true),
            ("1000/sec", true),
            ("'! 10/minute'", true),
            ("1/s", true),
            ("10/minutes", false),
            ("10/Second", false),
            ("10/", false),
            ("/second", false),
            ("fast", false),
        ] {
            assert_eq!(is_limit(text(limit)), expected, "{limit}");
        }
        assert!(is_number(text("50")) && is_number(text("0x1f")) && is_number(text("-1")));
        assert!(!is_number(text("yes")) && !is_number(text("true")));
    }

    #[test]
    fn narrow_ranges() {
        for (range, expected) in [
            ("192.0.2.1", true),
            ("192.0.2.0/24", true),
            ("10.0.0.0/8", true),
            ("0.0.0.0/0", false),
            ("128.0.0.0/1", false),
            ("0.0.0.0", false),
            ("192.0.2.0/255.255.255.0", false),
            ("192.0.2.0/", false),
            ("2001:db8::/32", true),
            ("2000::/3", false),
            ("::/0", false),
            ("lan", false),
        ] {
            assert_eq!(is_narrow(text(range)), expected, "{range}");
        }
    }
}
