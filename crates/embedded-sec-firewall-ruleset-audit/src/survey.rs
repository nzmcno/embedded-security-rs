//! What the table `filter` lets through: new connections to sample ports and to the
//! ports of the settings, on every interface that the rules tell apart.

use crate::finding::{Chain, Finding, FindingKind, Findings, Location, Place, Severity};
use crate::model::{Model, Policy};
use crate::net::{is_reachable_host, Family, Interface, Pattern};
use crate::packet::{Packet, Service, SAMPLE_PORTS};
use crate::rule::{ChainIndex, Rule, Target};
use crate::settings::{ManagedPort, Settings, Transport, MAX_PORTS};
use crate::walk::{walk, Work};

/// Interfaces, and destinations, that are told apart.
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

    fn iter(&self) -> impl Iterator<Item = T> + '_ {
        self.items.iter().copied().flatten()
    }
}

/// How a service gets through a chain.
#[derive(Clone, Copy)]
struct Exposure {
    level: Level,
    /// Remote addresses that get through, on the best interface.
    sources: u32,
    /// All remote addresses.
    everyone: u32,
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
    fn expose(
        &self,
        service: Service,
        destinations: impl Iterator<Item = Option<u128>> + Clone,
        work: &mut Work,
    ) -> Exposure {
        let mut packet = Packet::new(self.chain, self.family, service);
        let mut exposure = Exposure {
            level: Level {
                reach: Reach::Closed,
                doubt: false,
            },
            sources: 0,
            everyone: packet.everyone().count_ones(),
            accepted_at: None,
            by_policy: false,
            dropped_at: None,
            unclear_at: None,
        };
        let (mut all, mut unnamed, mut any) = (true, false, false);
        for input in self.inputs.iter() {
            for output in self.outputs.iter() {
                if input == output && input != Some(Interface::Unnamed) {
                    // Back out of the same interface.
                    continue;
                }
                (packet.input, packet.output) = (input, output);
                let (mut open, mut doubt) = (0, 0);
                for destination in destinations.clone() {
                    packet.destination = destination;
                    let verdict = walk(self.model, self.start, &packet, work);
                    open |= verdict.open();
                    doubt |= verdict.doubt();
                    let sources = verdict.open().count_ones();
                    if sources > exposure.sources {
                        exposure.sources = sources;
                        exposure.accepted_at = verdict.accepted_at();
                        exposure.by_policy = verdict.by_policy;
                    }
                    if exposure.dropped_at.is_none() {
                        exposure.dropped_at = verdict.dropped_at();
                    }
                    if verdict.doubt() != 0 && exposure.unclear_at.is_none() {
                        exposure.unclear_at = verdict.unclear_at();
                    }
                    if open == packet.everyone() {
                        break;
                    }
                }
                if open != 0 {
                    any = true;
                    unnamed |= [input, output]
                        .iter()
                        .flatten()
                        .all(|interface| *interface == Interface::Unnamed);
                } else {
                    all = false;
                    exposure.level.doubt |= doubt != 0;
                }
            }
        }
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
            self.expose(service, self.usual_destinations(), work)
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
        let least = least(samples.iter().flat_map(|(_, sample)| sample));
        let doubt = samples
            .iter()
            .flat_map(|(_, sample)| sample)
            .find(|exposure| exposure.level.doubt);

        if least.level.reach != Reach::Closed {
            let kind = if least.by_policy {
                FindingKind::PolicyOpen(self.chain)
            } else if least.level.reach == Reach::All {
                FindingKind::AcceptAll(self.chain)
            } else {
                FindingKind::AcceptInterface(self.chain)
            };
            let severity = self.severity(least, Severity::High);
            findings.report(severity, kind, self.location(least.accepted_at));
        } else {
            for (transport, sample) in &samples {
                let widest = sample.iter().fold(&sample[0], |widest, exposure| {
                    if exposure.level.reach > widest.level.reach {
                        exposure
                    } else {
                        widest
                    }
                });
                if widest.level.reach == Reach::Closed {
                    continue;
                }
                let is_whole = self::least(sample.iter()).level.reach != Reach::Closed;
                let full = if is_whole {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let kind = FindingKind::PortRange(self.chain, *transport);
                let severity = self.severity(widest, full);
                findings.report(severity, kind, self.location(widest.accepted_at));
            }
            let blocks_something = samples
                .iter()
                .flat_map(|(_, sample)| sample)
                .any(|exposure| exposure.level.is_closed());
            if blocks_something {
                self.policy_fallback(findings);
            }
        }
        let mut unclear_at = doubt.map(|exposure| exposure.unclear_at);
        if self.chain == Chain::Forward && least.level.reach == Reach::Closed {
            let unclear = self.open_destination(work, findings);
            unclear_at = unclear_at.or(unclear);
        }
        // After the work limit everything is unclear, and that is reported once.
        if let Some(place) = unclear_at.filter(|_| !work.exhausted) {
            let kind = FindingKind::ChainUnclear(self.chain);
            findings.report(Severity::Medium, kind, self.location(place));
        }
        Level {
            reach: least.level.reach,
            doubt: doubt.is_some(),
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

    /// Looks for a destination to which everything is forwarded. Returns the place
    /// of a rule that leaves this open.
    fn open_destination<const F: usize>(
        &self,
        work: &mut Work,
        findings: &mut Findings<F>,
    ) -> Option<Option<Place>> {
        let mut unclear_at = None;
        for destination in self.destinations.iter().skip(1) {
            let mut weakest: Option<Exposure> = None;
            for transport in [Transport::Tcp, Transport::Udp] {
                for port in SAMPLE_PORTS {
                    let service = Service::Port(ManagedPort { transport, port });
                    let only = core::iter::once(destination);
                    let exposure = self.expose(service, only, work);
                    let is_less = weakest
                        .map_or(true, |known| exposure.level.reach < known.level.reach);
                    if is_less {
                        weakest = Some(exposure);
                    }
                    if exposure.level.reach == Reach::Closed {
                        break;
                    }
                }
                if weakest.is_some_and(|known| known.level.reach == Reach::Closed) {
                    break;
                }
            }
            let Some(weakest) = weakest else { continue };
            if weakest.level.reach != Reach::Closed {
                let severity = self.severity(&weakest, Severity::Medium);
                let place = self.location(weakest.accepted_at);
                findings.report(severity, FindingKind::AcceptDestination, place);
                break;
            }
            if weakest.level.doubt && unclear_at.is_none() {
                unclear_at = Some(weakest.unclear_at);
            }
        }
        unclear_at
    }

    /// Reports ports of the settings that are more open than the chain as a whole.
    fn ports<const F: usize>(
        &self,
        settings: &Settings<'_>,
        levels: &mut [Level; MAX_PORTS],
        work: &mut Work,
        findings: &mut Findings<F>,
    ) {
        let whole = [Transport::Tcp, Transport::Udp].map(|transport| {
            let sample = self.sample(transport, work);
            Level {
                reach: least(sample.iter()).level.reach,
                doubt: sample.iter().any(|exposure| exposure.level.doubt),
            }
        });
        for (port, level) in settings.ports.iter().zip(levels) {
            let service = Service::Port(*port);
            let exposure = self.expose(service, self.usual_destinations(), work);
            *level = exposure.level;
            if work.exhausted {
                continue;
            }
            let [tcp, udp] = whole;
            let whole = match port.transport {
                Transport::Tcp => tcp,
                Transport::Udp => udp,
            };
            if exposure.level.reach > whole.reach {
                let kind = FindingKind::PortOpen(self.chain, *port);
                let severity = self.severity(&exposure, Severity::High);
                findings.report(severity, kind, self.location(exposure.accepted_at));
            }
            if exposure.level.doubt && !whole.doubt {
                let kind = FindingKind::PortUnclear(self.chain, *port);
                let place = self.location(exposure.unclear_at);
                findings.report(Severity::Medium, kind, place);
            }
        }
    }

    /// OUTPUT is rarely limited. One finding says whether it is.
    fn output<const F: usize>(&self, work: &mut Work, findings: &mut Findings<F>) {
        let [tcp, udp] = [Transport::Tcp, Transport::Udp].map(|transport| {
            let [_, port, ..] = SAMPLE_PORTS;
            let service = Service::Port(ManagedPort { transport, port });
            self.expose(service, self.usual_destinations(), work)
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
        let established = self.expose(Service::Established, self.usual_destinations(), work);
        let is_unused = whole.is_closed() && established.level.is_closed();
        if self.chain == Chain::Forward && is_unused {
            // Nothing is forwarded, so no message has to pass.
            return;
        }
        let mut unclear = None;
        if self.chain == Chain::Input {
            let neighbors = [135, 136]
                .map(|kind| self.expose(Service::Neighbor(kind), self.usual_destinations(), work));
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
        let too_big = self.expose(Service::PacketTooBig, self.usual_destinations(), work);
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

/// The exposure with the smallest reach, the first of equals.
fn least<'e>(mut exposures: impl Iterator<Item = &'e Exposure>) -> &'e Exposure {
    static NOTHING: Exposure = Exposure {
        level: Level::UNKNOWN,
        sources: 0,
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
        if exposure.level.reach < least.level.reach {
            exposure
        } else {
            least
        }
    })
}
