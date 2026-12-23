//! What the table `filter` lets through: new connections to sample ports and to the
//! ports of the settings, on every interface that the rules tell apart.

use crate::condition::meets;
use crate::finding::{Chain, Finding, FindingKind, Findings, Location, Place, Severity};
use crate::model::{Model, Policy};
use crate::net::{is_reachable_host, Family, Interface, Pattern};
use crate::packet::{number, Packet, Service, SAMPLE_PORTS};
use crate::rule::{ChainIndex, Rule, Target};
use crate::settings::{ManagedPort, Settings, Transport, MAX_PORTS};
use crate::walk::{walk, Work};

/// Interfaces, and destinations, that are told apart. `Opening` has one bit for each
/// interface.
const MAX_NAMES: usize = 32;

/// Bit of a built-in chain in `ChainEntry::reached_from`.
pub(crate) const fn bit(chain: Chain) -> u8 {
    match chain {
        Chain::Input => 1,
        Chain::Forward => 2,
        Chain::Output => 4,
    }
}

/// On which interfaces something gets through. Ordered from none to all.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Reach {
    Closed,
    /// Only on interfaces that a rule names.
    Named,
    /// On interfaces that no rule names, but not on all that rules name.
    Unnamed,
    /// On all, or on an interface that the settings call outside.
    All,
}

/// How open something is.
#[derive(Clone, Copy)]
pub(crate) struct Level {
    pub(crate) reach: Reach,
    /// Rules that this crate cannot judge may let through more.
    pub(crate) doubt: bool,
}

impl Level {
    pub(crate) const UNKNOWN: Self = Self {
        reach: Reach::Closed,
        doubt: true,
    };

    /// `true` if this is certainly more open than `other`.
    const fn exceeds(self, other: Self) -> bool {
        self.reach as u8 > other.reach as u8 && !other.doubt
    }

    const fn is_closed(self) -> bool {
        matches!(self.reach, Reach::Closed) && !self.doubt
    }
}

/// What the comparison of the two IP versions needs.
#[derive(Clone, Copy)]
pub(crate) struct Summary {
    input: Level,
    forward: Level,
    /// In INPUT, for each port of the settings.
    ports: [Level; MAX_PORTS],
}

impl Summary {
    pub(crate) const UNKNOWN: Self = Self {
        input: Level::UNKNOWN,
        forward: Level::UNKNOWN,
        ports: [Level::UNKNOWN; MAX_PORTS],
    };
}

/// Different items, in the order in which they were added.
struct Distinct<T: Copy + PartialEq> {
    items: [Option<T>; MAX_NAMES],
    len: usize,
    is_full: bool,
}

impl<T: Copy + PartialEq> Distinct<T> {
    const fn new() -> Self {
        Self {
            items: [None; MAX_NAMES],
            len: 0,
            is_full: false,
        }
    }

    fn add(&mut self, item: T) {
        if self.iter().any(|known| known == item) {
            return;
        }
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(item);
            self.len += 1;
        } else {
            self.is_full = true;
        }
    }

    fn iter(&self) -> impl Iterator<Item = T> + Clone + '_ {
        self.items.iter().copied().flatten()
    }
}

/// What gets through, in a form that can be compared.
#[derive(Clone, Copy)]
struct Opening {
    reach: Reach,
    /// Interfaces on which it arrives, one bit for each entry of `Survey::inputs`.
    inputs: u32,
    /// Interfaces on which it leaves, one bit for each entry of `Survey::outputs`.
    outputs: u32,
    /// See `Exposure::sources`.
    sources: u32,
    /// Remote addresses that get through, added up over all pairs of interfaces.
    total: u32,
}

impl Opening {
    const NONE: Self = Self {
        reach: Reach::Closed,
        inputs: 0,
        outputs: 0,
        sources: 0,
        total: 0,
    };

    /// `true` if this lets in something that `other` does not: on another interface
    /// or from more addresses.
    const fn exceeds(self, other: Self) -> bool {
        self.reach as u8 > other.reach as u8
            || self.inputs & !other.inputs != 0
            || self.outputs & !other.outputs != 0
            || self.sources > other.sources
            || self.total > other.total
    }

    /// What both let in.
    fn common(self, other: Self) -> Self {
        Self {
            reach: self.reach.min(other.reach),
            inputs: self.inputs & other.inputs,
            outputs: self.outputs & other.outputs,
            sources: self.sources.min(other.sources),
            total: self.total.min(other.total),
        }
    }
}

/// How a service gets through a chain.
#[derive(Clone, Copy)]
struct Exposure {
    level: Level,
    /// A rule that this crate cannot judge may let in more addresses on an interface
    /// where less than most of them get through for certain.
    may_widen: bool,
    inputs: u32,
    outputs: u32,
    /// Remote addresses that get through on interfaces that no rule names, or, if
    /// none does there, on the best interface.
    sources: u32,
    total: u32,
    /// All remote addresses.
    everyone: u32,
    /// The rule for what is not known yet, see `Survey::expose`.
    accepted_at: Option<Place>,
    by_policy: bool,
    dropped_at: Option<Place>,
    unclear_at: Option<Place>,
}

impl Exposure {
    /// Most of the sample addresses get through, not only some blocks.
    const fn is_public(&self) -> bool {
        self.sources * 2 > self.everyone
    }

    /// Rules that this crate cannot judge may let in more than is reported as open.
    const fn is_unclear(&self) -> bool {
        self.level.doubt || self.may_widen
    }

    const fn opening(&self) -> Opening {
        Opening {
            reach: self.level.reach,
            inputs: self.inputs,
            outputs: self.outputs,
            sources: self.sources,
            total: self.total,
        }
    }

    /// Orders exposures by how much they let in.
    const fn rank(&self) -> (Reach, u32, u32) {
        (self.level.reach, self.sources, self.total)
    }
}

/// One built-in chain and the packets that are sent to it.
struct Survey<'x, const C: usize, const R: usize> {
    model: &'x Model<'x, C, R>,
    family: Family,
    chain: Chain,
    start: ChainIndex,
    inputs: Distinct<Option<Interface<'x>>>,
    outputs: Distinct<Option<Interface<'x>>>,
    /// Destinations that the rules tell apart. `None` for any other.
    destinations: Distinct<Option<u128>>,
    /// The settings name the outside interfaces, and only these are tried.
    outside_known: bool,
}

/// Judges the built-in chains and compares them with those of the other IP version.
pub(crate) fn survey<const C: usize, const R: usize, const F: usize>(
    model: &Model<'_, C, R>,
    family: Family,
    settings: &Settings<'_>,
    other: Option<&Summary>,
    work: &mut Work,
    findings: &mut Findings<F>,
) -> Summary {
    let mut summary = Summary::UNKNOWN;
    check_outside_names(model, family, settings, findings);
    for chain in [Chain::Input, Chain::Forward, Chain::Output] {
        let Some(start) = model.built_in(chain) else {
            let severity = match chain {
                Chain::Input | Chain::Forward => Severity::High,
                Chain::Output => Severity::Info,
            };
            let kind = FindingKind::ChainMissing(chain);
            findings.report(severity, kind, Location::text(family));
            continue;
        };
        let survey = Survey::new(model, family, chain, start, settings);
        if survey.is_full() {
            let kind = FindingKind::TooManyNames;
            findings.report(Severity::Medium, kind, survey.policy_location());
        }
        match chain {
            Chain::Input => {
                summary.input = survey.connections(work, findings);
                survey.ports(settings, &mut summary.ports, work, findings);
            }
            Chain::Forward => {
                summary.forward = survey.connections(work, findings);
                let mut ports = [Level::UNKNOWN; MAX_PORTS];
                survey.ports(settings, &mut ports, work, findings);
            }
            Chain::Output => survey.output(work, findings),
        }
        if let Some(other) = other {
            survey.compare(&summary, other, settings, findings);
        }
        if family == Family::V6 {
            survey.icmpv6(&summary, settings, work, findings);
        }
    }
    summary
}

/// An outside interface that no rule names is probably misspelt, if rules do name
/// others.
fn check_outside_names<const C: usize, const R: usize, const F: usize>(
    model: &Model<'_, C, R>,
    family: Family,
    settings: &Settings<'_>,
    findings: &mut Findings<F>,
) {
    let named = || {
        let limits = model.rules().iter().flat_map(|rule| [rule.input, rule.output]);
        limits
            .flatten()
            .map(|limit| limit.value)
            .filter(|pattern| !pattern.is_loopback())
    };
    let is_unknown = |name: &&str| {
        let interface = Interface::Named(name.as_bytes());
        !named().any(|pattern| pattern.matches(&interface))
    };
    if named().next().is_some() && settings.outside.iter().any(is_unknown) {
        let kind = FindingKind::OutsideNotNamed;
        findings.report(Severity::Low, kind, Location::text(family));
    }
}

impl<'x, const C: usize, const R: usize> Survey<'x, C, R> {
    fn new(
        model: &'x Model<'x, C, R>,
        family: Family,
        chain: Chain,
        start: ChainIndex,
        settings: &Settings<'x>,
    ) -> Self {
        let mut survey = Self {
            model,
            family,
            chain,
            start,
            inputs: Distinct::new(),
            outputs: Distinct::new(),
            destinations: Distinct::new(),
            outside_known: !settings.outside.is_empty(),
        };
        let outside = || {
            let names = settings.outside.iter();
            names.map(|name| Interface::Named(name.as_bytes()))
        };
        // The side that faces the remote address.
        let remote = match chain {
            Chain::Input => {
                survey.outputs.add(None);
                &mut survey.inputs
            }
            Chain::Forward => &mut survey.inputs,
            Chain::Output => {
                survey.inputs.add(None);
                &mut survey.outputs
            }
        };
        if survey.outside_known {
            outside().for_each(|interface| remote.add(Some(interface)));
        } else {
            remote.add(Some(Interface::Unnamed));
        }
        if chain == Chain::Forward {
            survey.outputs.add(Some(Interface::Unnamed));
        }

        let reached = |rule: &&Rule<'x>| model.is_reached(rule, bit(chain));
        for rule in model.rules().iter().filter(reached) {
            let name = |pattern: &Pattern<'x>| {
                (!pattern.is_loopback()).then(|| Interface::of(pattern))
            };
            let input = rule.input.as_ref().and_then(|limit| name(&limit.value));
            let output = rule.output.as_ref().and_then(|limit| name(&limit.value));
            if let Some(input) = input.filter(|_| chain != Chain::Output) {
                if !survey.outside_known {
                    survey.inputs.add(Some(input));
                }
            }
            if let Some(output) = output.filter(|_| chain != Chain::Input) {
                let is_outside = outside().any(|interface| interface == output);
                if !survey.outside_known || (chain == Chain::Forward && !is_outside) {
                    survey.outputs.add(Some(output));
                }
            }
        }

        survey.destinations.add(None);
        for rule in model.rules().iter().filter(reached) {
            let Some(limit) = &rule.destination else {
                continue;
            };
            // In FORWARD, only destinations that may be open as a whole are tried.
            let matters = match chain {
                Chain::Input => true,
                Chain::Forward => {
                    rule.destination_ports.is_none() && rule.target != Target::Continue
                }
                Chain::Output => false,
            };
            let address = limit.value.address();
            if matters && is_reachable_host(address, family) {
                survey.destinations.add(Some(address));
            }
        }
        survey
    }

    const fn is_full(&self) -> bool {
        self.inputs.is_full || self.outputs.is_full || self.destinations.is_full
    }

    fn location(&self, place: Option<Place>) -> Location {
        place.map_or(Location::text(self.family), |place| {
            Location::new(self.family, place)
        })
    }

    fn policy_location(&self) -> Location {
        self.location(self.model.chain(self.start).map(|entry| Place {
            chain: self.start,
            line: entry.line,
        }))
    }

    /// Sends a packet for every pair of interfaces. For one pair, it is enough if
    /// one of the destinations gets through.
    ///
    /// `known` is what was reported before. The place in the result is, if possible,
    /// that of a rule which opens another interface.
    fn expose(
        &self,
        service: Service,
        destinations: impl Iterator<Item = Option<u128>> + Clone,
        known: Opening,
        work: &mut Work,
    ) -> Exposure {
        let mut packet = Packet::new(self.chain, self.family, service);
        let mut exposure = Exposure {
            level: Level {
                reach: Reach::Closed,
                doubt: false,
            },
            may_widen: false,
            inputs: 0,
            outputs: 0,
            sources: 0,
            total: 0,
            everyone: packet.everyone().count_ones(),
            accepted_at: None,
            by_policy: false,
            dropped_at: None,
            unclear_at: None,
        };
        let (mut all, mut unnamed, mut any) = (true, false, false);
        // The ways that decide about `sources` and about the place.
        let mut widest = (false, 0u32);
        let mut shown = (false, false, 0u32);
        for (input_bit, input) in bits().zip(self.inputs.iter()) {
            for (output_bit, output) in bits().zip(self.outputs.iter()) {
                if input == output && input != Some(Interface::Unnamed) {
                    // Back out of the same interface.
                    continue;
                }
                (packet.input, packet.output) = (input, output);
                let is_unnamed = [input, output]
                    .iter()
                    .flatten()
                    .all(|interface| *interface == Interface::Unnamed);
                let is_new = input_bit & !known.inputs != 0 || output_bit & !known.outputs != 0;
                let (mut open, mut doubt) = (0u32, 0u32);
                let mut unclear_at = None;
                for destination in destinations.clone() {
                    packet.destination = destination;
                    let verdict = walk(self.model, self.start, &packet, work);
                    open |= verdict.open();
                    doubt |= verdict.doubt();
                    let sources = verdict.open().count_ones();
                    if sources > 0 {
                        widest = widest.max((is_unnamed, sources));
                        let way = (is_new, is_unnamed, sources);
                        if way > shown {
                            shown = way;
                            exposure.accepted_at = verdict.accepted_at();
                            exposure.by_policy = verdict.by_policy;
                        }
                    }
                    if exposure.dropped_at.is_none() {
                        exposure.dropped_at = verdict.dropped_at();
                    }
                    if verdict.doubt() != 0 && unclear_at.is_none() {
                        unclear_at = verdict.unclear_at();
                    }
                    if open == packet.everyone() {
                        break;
                    }
                }
                let sources = open.count_ones();
                let mut is_unclear = doubt & !open != 0;
                if open != 0 {
                    any = true;
                    unnamed |= is_unnamed;
                    exposure.inputs |= input_bit;
                    exposure.outputs |= output_bit;
                    exposure.total = exposure.total.saturating_add(sources);
                    // If most addresses get through, the others change nothing.
                    is_unclear &= sources * 2 <= exposure.everyone;
                    exposure.may_widen |= is_unclear;
                } else {
                    all = false;
                    exposure.level.doubt |= is_unclear;
                }
                if is_unclear && exposure.unclear_at.is_none() {
                    exposure.unclear_at = unclear_at;
                }
            }
        }
        exposure.sources = widest.1;
        exposure.level.reach = if any && (all || self.outside_known) {
            Reach::All
        } else if unnamed {
            Reach::Unnamed
        } else if any {
            Reach::Named
        } else {
            Reach::Closed
        };
        exposure
    }

    /// Destinations for the question whether a service gets through at all.
    fn usual_destinations(&self) -> impl Iterator<Item = Option<u128>> + Clone + '_ {
        // In FORWARD, a rule for one host is a decision about that host.
        let count = if self.chain == Chain::Forward {
            1
        } else {
            MAX_NAMES
        };
        self.destinations.items.iter().copied().flatten().take(count)
    }

    fn sample(&self, transport: Transport, work: &mut Work) -> [Exposure; 4] {
        SAMPLE_PORTS.map(|port| {
            let service = Service::Port(ManagedPort { transport, port });
            self.expose(service, self.usual_destinations(), Opening::NONE, work)
        })
    }

    /// Severity of an opening that is `full` if everybody can use it.
    fn severity(&self, exposure: &Exposure, full: Severity) -> Severity {
        match exposure.level.reach {
            Reach::All if exposure.is_public() => full,
            Reach::All | Reach::Unnamed => full.min(Severity::Medium),
            Reach::Named | Reach::Closed if self.chain == Chain::Input => Severity::Low,
            Reach::Named | Reach::Closed => Severity::Info,
        }
    }

    /// Reports whether arbitrary new connections get through.
    fn connections<const F: usize>(
        &self,
        work: &mut Work,
        findings: &mut Findings<F>,
    ) -> Level {
        let samples = [Transport::Tcp, Transport::Udp].map(|transport| {
            let sample = self.sample(transport, work);
            (transport, sample)
        });
        let every = || samples.iter().flat_map(|(_, sample)| sample);
        let least = least(every());
        // What all samples have in common is reported once.
        let whole = common(every());

        if whole.reach != Reach::Closed {
            let kind = if least.by_policy {
                FindingKind::PolicyOpen(self.chain)
            } else if least.level.reach == Reach::All {
                FindingKind::AcceptAll(self.chain)
            } else {
                FindingKind::AcceptInterface(self.chain)
            };
            let severity = self.severity(least, Severity::High);
            findings.report(severity, kind, self.location(least.accepted_at));
        }
        // One protocol can be wider open than that, for example TCP on all interfaces
        // next to everything on the inner one.
        for (transport, sample) in &samples {
            let widest = SAMPLE_PORTS
                .into_iter()
                .zip(sample)
                .filter(|(_, exposure)| exposure.opening().exceeds(whole))
                .reduce(|widest, next| {
                    if next.1.rank() > widest.1.rank() {
                        next
                    } else {
                        widest
                    }
                });
            let Some((port, widest)) = widest else {
                continue;
            };
            let full = if common(sample).exceeds(whole) {
                Severity::High
            } else {
                Severity::Medium
            };
            // Once more, for the place of the part that is not reported yet.
            let service = Service::Port(ManagedPort {
                transport: *transport,
                port,
            });
            let again = self.expose(service, self.usual_destinations(), whole, work);
            let place = again.accepted_at.or(widest.accepted_at);
            let kind = FindingKind::PortRange(self.chain, *transport);
            findings.report(self.severity(widest, full), kind, self.location(place));
        }
        let blocks_something = every()
            .any(|exposure| exposure.level.reach != Reach::All && !exposure.level.doubt);
        if blocks_something && !least.by_policy {
            self.policy_fallback(findings);
        }

        let mut unclear_at = every()
            .find(|exposure| exposure.is_unclear())
            .map(|exposure| exposure.unclear_at);
        let is_open_to_all = whole.reach == Reach::All && least.is_public();
        if self.chain == Chain::Forward && !is_open_to_all {
            let unclear = self.open_destination(whole, work, findings);
            unclear_at = unclear_at.or(unclear);
        }
        // After the work limit everything is unclear, and that is reported once.
        if let Some(place) = unclear_at.filter(|_| !work.exhausted) {
            let kind = FindingKind::ChainUnclear(self.chain);
            findings.report(Severity::Medium, kind, self.location(place));
        }
        Level {
            reach: whole.reach,
            doubt: every().any(|exposure| exposure.level.doubt),
        }
    }

    /// Rules block although the policy is `ACCEPT`.
    fn policy_fallback<const F: usize>(&self, findings: &mut Findings<F>) {
        let policy = self.model.chain(self.start).map(|entry| entry.policy);
        if policy == Some(Policy::Accept) {
            let kind = FindingKind::PolicyFallback(self.chain);
            findings.report(Severity::Info, kind, self.policy_location());
        }
    }

    /// Looks for a destination to which more is forwarded than `whole`, which was
    /// reported for all destinations. Returns the place of a rule that leaves this
    /// open.
    fn open_destination<const F: usize>(
        &self,
        whole: Opening,
        work: &mut Work,
        findings: &mut Findings<F>,
    ) -> Option<Option<Place>> {
        let mut unclear_at = None;
        // The first destination that is open for one of the two protocols.
        let mut partly = None;
        for destination in self.destinations.iter().skip(1) {
            let [tcp, udp] = [Transport::Tcp, Transport::Udp]
                .map(|transport| self.weakest(transport, destination, whole, work));
            match [&tcp, &udp].map(|exposure| exposure.opening().exceeds(whole)) {
                [true, true] => {
                    let weakest = least([&tcp, &udp].into_iter());
                    let severity = self.severity(weakest, Severity::Medium);
                    let place = self.location(weakest.accepted_at);
                    findings.report(severity, FindingKind::AcceptDestination, place);
                    return unclear_at;
                }
                [true, false] => partly = partly.or(Some((Transport::Tcp, tcp))),
                [false, true] => partly = partly.or(Some((Transport::Udp, udp))),
                [false, false] => {}
            }
            let unclear = [&tcp, &udp].into_iter().find(|exposure| exposure.is_unclear());
            unclear_at = unclear_at.or(unclear.map(|exposure| exposure.unclear_at));
        }
        if let Some((transport, exposure)) = partly {
            let kind = FindingKind::PortRange(self.chain, transport);
            let severity = self.severity(&exposure, Severity::Medium);
            findings.report(severity, kind, self.location(exposure.accepted_at));
        }
        unclear_at
    }

    /// The sample port that is least open for one destination. If one of them is not
    /// more open than `whole`, it is the answer, and the others are not tried.
    fn weakest(
        &self,
        transport: Transport,
        destination: Option<u128>,
        whole: Opening,
        work: &mut Work,
    ) -> Exposure {
        let only = core::iter::once(destination);
        let [first, others @ ..] =
            SAMPLE_PORTS.map(|port| Service::Port(ManagedPort { transport, port }));
        let mut weakest = self.expose(first, only.clone(), whole, work);
        for service in others {
            if !weakest.opening().exceeds(whole) {
                break;
            }
            let exposure = self.expose(service, only.clone(), whole, work);
            if !exposure.opening().exceeds(whole) || exposure.rank() < weakest.rank() {
                weakest = exposure;
            }
        }
        weakest
    }

    /// Reports ports of the settings that are more open than the rest of their
    /// protocol.
    fn ports<const F: usize>(
        &self,
        settings: &Settings<'_>,
        levels: &mut [Level; MAX_PORTS],
        work: &mut Work,
        findings: &mut Findings<F>,
    ) {
        let [tcp, udp] = [Transport::Tcp, Transport::Udp].map(|transport| {
            let sample = self.sample(transport, work);
            (common(&sample), sample.iter().any(Exposure::is_unclear))
        });
        let mut too_many = false;
        for (port, level) in settings.ports.iter().zip(levels) {
            let (whole, is_chain_unclear) = match port.transport {
                Transport::Tcp => tcp,
                Transport::Udp => udp,
            };
            let service = Service::Port(*port);
            let mut exposure = self.expose(service, self.usual_destinations(), whole, work);
            *level = exposure.level;
            let mut full = Severity::High;
            if self.chain == Chain::Forward && !exposure.opening().exceeds(whole) {
                // Open for a destination that a rule names?
                let named = self.destinations_of(*port);
                too_many |= named.is_full;
                let other = self.expose(service, named.iter(), whole, work);
                if other.opening().exceeds(whole) || !exposure.is_unclear() {
                    exposure = other;
                    full = Severity::Medium;
                }
            }
            if work.exhausted {
                continue;
            }
            if exposure.opening().exceeds(whole) {
                let kind = FindingKind::PortOpen(self.chain, *port);
                let severity = self.severity(&exposure, full);
                findings.report(severity, kind, self.location(exposure.accepted_at));
            }
            if exposure.is_unclear() && !is_chain_unclear {
                let kind = FindingKind::PortUnclear(self.chain, *port);
                let place = self.location(exposure.unclear_at);
                findings.report(Severity::Medium, kind, place);
            }
        }
        if too_many && !self.is_full() {
            let kind = FindingKind::TooManyNames;
            findings.report(Severity::Medium, kind, self.policy_location());
        }
    }

    /// Destinations for which a rule may decide about this port: rules with ports, and
    /// calls of other chains. Rules without ports are the task of `open_destination`.
    fn destinations_of(&self, port: ManagedPort) -> Distinct<Option<u128>> {
        let mut found = Distinct::new();
        for rule in self.model.rules() {
            let Some(limit) = &rule.destination else {
                continue;
            };
            let is_call = matches!(rule.target, Target::Jump(_) | Target::Goto(_));
            let address = limit.value.address();
            if (is_call || rule.destination_ports.is_some())
                && rule.target != Target::Continue
                && self.model.is_reached(rule, bit(self.chain))
                && meets(&rule.destination_ports, |ports| ports.contains(port.port))
                && meets(&rule.protocol, |value| *value == number(port.transport))
                && is_reachable_host(address, self.family)
            {
                found.add(Some(address));
            }
        }
        found
    }

    /// OUTPUT is rarely limited. One finding says whether it is.
    fn output<const F: usize>(&self, work: &mut Work, findings: &mut Findings<F>) {
        let [tcp, udp] = [Transport::Tcp, Transport::Udp].map(|transport| {
            let [_, port, ..] = SAMPLE_PORTS;
            let service = Service::Port(ManagedPort { transport, port });
            self.expose(service, self.usual_destinations(), Opening::NONE, work)
        });
        if tcp.level.doubt || udp.level.doubt {
            if !work.exhausted {
                let kind = FindingKind::ChainUnclear(self.chain);
                let place = tcp.unclear_at.or(udp.unclear_at);
                findings.report(Severity::Info, kind, self.location(place));
            }
        } else if tcp.level.reach == Reach::All && udp.level.reach == Reach::All {
            let kind = if tcp.by_policy {
                FindingKind::PolicyOpen(self.chain)
            } else {
                FindingKind::AcceptAll(self.chain)
            };
            findings.report(Severity::Info, kind, self.location(tcp.accepted_at));
        }
    }

    /// Reports where IPv6 lets in more than IPv4.
    fn compare<const F: usize>(
        &self,
        this: &Summary,
        other: &Summary,
        settings: &Settings<'_>,
        findings: &mut Findings<F>,
    ) {
        let (mut widest, mut count) = (Reach::Closed, 0u32);
        let mut check = |this: Level, other: Level| {
            if this.exceeds(other) {
                widest = widest.max(this.reach);
                count = count.saturating_add(1);
            }
        };
        match self.chain {
            Chain::Input => {
                check(this.input, other.input);
                let ports = this.ports.iter().zip(&other.ports);
                for (this, other) in ports.take(settings.ports.len()) {
                    check(*this, *other);
                }
            }
            Chain::Forward => check(this.forward, other.forward),
            Chain::Output => {}
        }
        if count > 0 {
            let severity = if widest == Reach::All {
                Severity::High
            } else {
                Severity::Medium
            };
            let kind = FindingKind::Ipv6Weaker(self.chain);
            findings.push(Finding::new(severity, kind, self.policy_location()).counted(count));
        }
    }

    /// Checks the ICMPv6 messages without which IPv6 does not work.
    fn icmpv6<const F: usize>(
        &self,
        summary: &Summary,
        settings: &Settings<'_>,
        work: &mut Work,
        findings: &mut Findings<F>,
    ) {
        let whole = match self.chain {
            Chain::Input => summary.input,
            Chain::Forward => summary.forward,
            Chain::Output => return,
        };
        let send = |service, work: &mut Work| {
            self.expose(service, self.usual_destinations(), Opening::NONE, work)
        };
        let established = send(Service::Established, work);
        let is_unused = whole.is_closed() && established.level.is_closed();
        if self.chain == Chain::Forward && is_unused {
            // Nothing is forwarded, so no message has to pass.
            return;
        }
        let mut unclear = None;
        if self.chain == Chain::Input {
            let neighbors = [135, 136].map(|kind| send(Service::Neighbor(kind), work));
            let ports = summary.ports.iter().take(settings.ports.len());
            if is_unused
                && neighbors.iter().all(|message| message.level.is_closed())
                && ports.copied().all(Level::is_closed)
            {
                let kind = FindingKind::Ipv6Closed;
                findings.report(Severity::Info, kind, self.policy_location());
                return;
            }
            let blocked = neighbors.iter().find(|message| message.level.is_closed());
            if let Some(blocked) = blocked {
                let kind = FindingKind::NeighborDiscoveryBlocked;
                findings.report(Severity::Medium, kind, self.location(blocked.dropped_at));
            }
            unclear = neighbors.iter().copied().find(Exposure::is_undecided);
        }
        let too_big = send(Service::PacketTooBig, work);
        if too_big.level.is_closed() {
            let kind = FindingKind::PacketTooBigBlocked(self.chain);
            findings.report(Severity::Medium, kind, self.location(too_big.dropped_at));
        }
        unclear = unclear.or(Some(too_big).filter(Exposure::is_undecided));
        if let Some(unclear) = unclear.filter(|_| !work.exhausted) {
            let place = self.location(unclear.unclear_at);
            findings.report(Severity::Low, FindingKind::Icmpv6Unclear, place);
        }
    }
}

impl Exposure {
    /// Nothing certainly gets through, but something may.
    fn is_undecided(&self) -> bool {
        self.level.reach == Reach::Closed && self.level.doubt
    }
}

/// One bit for each interface of a list.
fn bits() -> impl Iterator<Item = u32> {
    (0..u32::BITS).map(|index| 1u32 << index)
}

/// What all exposures have in common.
fn common<'e>(exposures: impl IntoIterator<Item = &'e Exposure>) -> Opening {
    exposures
        .into_iter()
        .map(Exposure::opening)
        .reduce(Opening::common)
        .unwrap_or(Opening::NONE)
}

/// The exposure that lets in the least, the first of equals.
fn least<'e>(mut exposures: impl Iterator<Item = &'e Exposure>) -> &'e Exposure {
    static NOTHING: Exposure = Exposure {
        level: Level::UNKNOWN,
        may_widen: false,
        inputs: 0,
        outputs: 0,
        sources: 0,
        total: 0,
        everyone: 0,
        accepted_at: None,
        by_policy: false,
        dropped_at: None,
        unclear_at: None,
    };
    let Some(first) = exposures.next() else {
        return &NOTHING;
    };
    exposures.fold(first, |least, exposure| {
        if exposure.rank() < least.rank() {
            exposure
        } else {
            least
        }
    })
}
