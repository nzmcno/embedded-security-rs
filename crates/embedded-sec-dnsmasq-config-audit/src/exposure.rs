//! Who gets an answer: DNS, DHCP, router advertisements and TFTP by interface and
//! address.

use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::policy::{Pattern, Policy, Reach};
use crate::reader::{named, settings, Seen, Setting};
use crate::text::Word;

/// Names that are kept from each kind of exception.
const MAX_NAMES: usize = 16;

/// Whom `local-service` lets ask.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LocalService {
    /// Everybody. It is missing or has no effect.
    Off,
    /// The subnets of all interfaces.
    Subnets,
    /// This machine.
    Host,
}

/// What an exception is about.
#[derive(Clone, Copy, Default)]
struct Scope {
    v4: bool,
    v6: bool,
    tftp: bool,
}

const ALL: Scope = Scope {
    v4: true,
    v6: true,
    tftp: true,
};
const V4: Scope = Scope {
    v4: true,
    v6: false,
    tftp: false,
};
const V6: Scope = Scope {
    v4: false,
    v6: true,
    tftp: false,
};

/// Interfaces that something does not apply to.
struct Exceptions<'a> {
    names: [Option<(Pattern<'a>, Scope)>; MAX_NAMES],
    len: usize,
}

impl<'a> Exceptions<'a> {
    const NONE: Self = Self {
        names: [None; MAX_NAMES],
        len: 0,
    };

    fn add(
        &mut self,
        name: Word<'a>,
        scope: Scope,
        setting: &Setting<'_>,
        report: &mut dyn Report,
    ) {
        if let Some(slot) = self.names.get_mut(self.len) {
            *slot = Some((Pattern::new(name), scope));
        } else if self.len == MAX_NAMES {
            report.add(setting.finding(Severity::High, FindingKind::TooManyNames));
        }
        self.len = self.len.saturating_add(1);
    }

    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// What is excepted for all interfaces that `name` means.
    fn scope(&self, name: Pattern<'_>) -> Scope {
        let mut scope = Scope::default();
        for (exception, own) in self.names.iter().flatten() {
            if exception.covers(name) {
                scope.v4 |= own.v4;
                scope.v6 |= own.v6;
                scope.tftp |= own.tftp;
            }
        }
        scope
    }
}

/// What the DHCP ranges switch on.
#[derive(Default)]
struct Ranges {
    v4: Option<Place>,
    v6: Option<Place>,
    router: Option<Place>,
}

impl Ranges {
    fn read(files: &[&[u8]], seen: &Seen, report: &mut dyn Report) -> Self {
        let mut ranges = Self::default();
        let mut has_v6 = false;
        for range in named(files, "dhcp-range") {
            let place = Some(range.place);
            let address = range.items().find_map(Word::address);
            let mode = |name: &str| range.items().any(|item| item.is(name));
            let advertises = ["ra-only", "slaac", "ra-names", "ra-stateless", "ra-advrouter"]
                .into_iter()
                .any(mode);
            let is_v6 = address.is_some_and(|address| address.is_ipv6())
                || advertises
                || range.items().any(|item| item.starts_with("constructor:"));
            if address.is_none() {
                report.add(range.finding(Severity::Medium, FindingKind::ValueMalformed));
            }
            has_v6 |= is_v6 || address.is_none();
            if !is_v6 || address.is_none() {
                ranges.v4 = ranges.v4.or(place);
            }
            if (is_v6 && !mode("ra-only")) || address.is_none() {
                ranges.v6 = ranges.v6.or(place);
            }
            if advertises {
                ranges.router = ranges.router.or(place);
            }
        }
        if let Some(enable) = seen.place("enable-ra") {
            if has_v6 {
                ranges.router = ranges.router.or(Some(enable));
            } else if seen.has("dhcp-range") {
                report.add(
                    Finding::new(Severity::Low, FindingKind::WithoutEffect)
                        .at(Some(enable))
                        .option("enable-ra"),
                );
            }
        }
        ranges
    }

    const fn is_empty(&self) -> bool {
        self.v4.is_none() && self.v6.is_none() && self.router.is_none()
    }
}

struct Audit<'a> {
    files: &'a [&'a [u8]],
    policy: &'a Policy<'a>,
    dns: bool,
    /// Place of `enable-tftp` without interfaces of its own.
    tftp: Option<Place>,
    ranges: Ranges,
    excluded: Exceptions<'a>,
    no_dhcp: Exceptions<'a>,
    authoritative: Exceptions<'a>,
    dhcp_outside: bool,
}

/// Judges all services. `dns` is `false` if DNS is switched off.
pub(crate) fn audit<'a>(
    files: &'a [&'a [u8]],
    policy: &'a Policy<'a>,
    seen: &Seen,
    dns: bool,
    report: &mut dyn Report,
) {
    let mut audit = Audit {
        files,
        policy,
        dns,
        tftp: None,
        ranges: Ranges::read(files, seen, report),
        excluded: Exceptions::NONE,
        no_dhcp: Exceptions::NONE,
        authoritative: Exceptions::NONE,
        dhcp_outside: false,
    };
    audit.read_exceptions(report);
    if dns || audit.tftp.is_some() || !audit.ranges.is_empty() {
        audit.listeners(seen, report);
        audit.addresses(report);
    }
    audit.tftp_interfaces(report);
    audit.bridges(report);
    audit.dhcp_authoritative(seen, report);
    if let Some(place) = seen.place("auth-server").filter(|_| dns) {
        report.add(
            Finding::new(Severity::Info, FindingKind::AuthServer)
                .at(Some(place))
                .option("auth-server"),
        );
        if let Some(place) = seen.place("auth-sec-servers") {
            if !seen.has("auth-peer") {
                report.add(
                    Finding::new(Severity::Low, FindingKind::ZoneTransfer)
                        .at(Some(place))
                        .option("auth-peer"),
                );
            }
        }
    }
}

impl<'a> Audit<'a> {
    fn read_exceptions(&mut self, report: &mut dyn Report) {
        for setting in settings(self.files) {
            let (list, scope) = match setting.name() {
                "except-interface" => (&mut self.excluded, ALL),
                "no-dhcp-interface" => (&mut self.no_dhcp, ALL),
                "no-dhcpv4-interface" => (&mut self.no_dhcp, V4),
                "no-dhcpv6-interface" => (&mut self.no_dhcp, V6),
                "auth-server" => {
                    // The first one is a domain.
                    for item in setting.items().skip(1) {
                        let (name, family) = item.cut(b'/');
                        let scope = match family {
                            None => ALL,
                            Some(family) if family.is("4") => V4,
                            Some(family) if family.is("6") => V6,
                            Some(_) => {
                                let kind = FindingKind::ValueMalformed;
                                report.add(setting.finding(Severity::Medium, kind));
                                continue;
                            }
                        };
                        if name.address().is_none() {
                            self.authoritative.add(name, scope, &setting, report);
                        }
                    }
                    continue;
                }
                "enable-tftp" => {
                    if setting.value.is_empty() {
                        self.tftp = self.tftp.or(Some(setting.place));
                    }
                    continue;
                }
                _ => continue,
            };
            for item in setting.items() {
                list.add(item, scope, &setting, report);
            }
        }
    }

    /// Judges `interface`, or that it is missing.
    fn listeners(&mut self, seen: &Seen, report: &mut dyn Report) {
        let mut everything = None;
        // Commas alone do not limit anything.
        let mut is_limited = named(self.files, "listen-address")
            .any(|setting| setting.items().next().is_some());
        for setting in named(self.files, "interface") {
            for item in setting.items() {
                is_limited = true;
                let name = interface_of_label(item);
                if name.is_everything() {
                    everything = everything.or(Some(setting.place));
                } else if self.policy.interface_reach(name) == Reach::Unknown
                    && !self.excluded.scope(name).v4
                {
                    let kind = FindingKind::InterfaceUnknown;
                    report.add(setting.finding(Severity::Medium, kind));
                }
            }
        }
        let serves_all = everything.is_some() || !is_limited;
        let local_service = self.local_service(seen, report);

        let mut names_outside = false;
        let mut is_open = false;
        for outside in self.policy.outside_interfaces() {
            names_outside = true;
            if serves_all {
                // Without any limit, one finding for all of them follows below.
                let is_single = !self.excluded.is_empty();
                is_open |= self.interface_outside(outside, everything, is_single, report);
                continue;
            }
            for setting in named(self.files, "interface") {
                for item in setting.items() {
                    if let Some(name) = interface_of_label(item).common(outside) {
                        self.interface_outside(name, Some(setting.place), true, report);
                    }
                }
            }
        }

        if !serves_all {
            return;
        }
        // `local-service=host` is about DNS only.
        let is_host_only = local_service == LocalService::Host
            && self.tftp.is_none()
            && self.ranges.is_empty();
        if !names_outside && !is_host_only {
            // Whether one of them is outside is not known.
            let kind = FindingKind::InterfaceUnknown;
            report.add(Finding::new(Severity::Medium, kind).at(everything));
        }
        if local_service != LocalService::Off {
            return;
        }
        if self.excluded.is_empty() && (is_open || !names_outside) {
            if self.dns {
                let finding = Finding::new(self.severity(), FindingKind::DnsEverywhere);
                report.add(finding.at(everything).option("interface"));
            }
        } else if !is_open {
            let place = everything.or(seen.any(&["except-interface", "auth-server"]));
            report.add(Finding::new(Severity::Low, FindingKind::ServesTheRest).at(place));
        }
    }

    /// Judges an outside interface to which the line at `place` leads. `true` if DNS
    /// answers there as a resolver.
    fn interface_outside(
        &mut self,
        name: Pattern<'_>,
        place: Option<Place>,
        report_dns: bool,
        report: &mut dyn Report,
    ) -> bool {
        if self.excluded.scope(name).v4 {
            return false;
        }
        let authoritative = self.authoritative.scope(name);
        let is_open = !(authoritative.v4 && authoritative.v6);
        if is_open && self.dns && report_dns {
            let finding = Finding::new(self.severity(), FindingKind::DnsOutside);
            report.add(finding.at(place).option("interface"));
        }
        let no_dhcp = self.no_dhcp.scope(name);
        self.dhcp(place, no_dhcp, report);
        if self.tftp.is_some() && !no_dhcp.tftp {
            self.tftp_outside(self.tftp, place, report);
        }
        is_open
    }

    /// Judges `local-service`.
    fn local_service(&self, seen: &Seen, report: &mut dyn Report) -> LocalService {
        let Some(place) = seen.place("local-service") else {
            return LocalService::Off;
        };
        let mut is_local = true;
        let mut is_host = true;
        for setting in named(self.files, "local-service") {
            is_host &= setting.value.is("host");
            if setting.value.is("host") {
                // Not in the manual page of 2.85, but in that of 2.90.
                if self.policy.may_be_before(90) {
                    let severity = match self.policy.version() {
                        Some(_) => Severity::Medium,
                        None => Severity::Info,
                    };
                    report.add(setting.finding(severity, FindingKind::OptionVersion));
                }
            } else if !setting.value.is_empty() && !setting.value.is("net") {
                is_local = false;
                report.add(setting.finding(Severity::Medium, FindingKind::ValueMalformed));
            }
        }
        if let Some(limit) = seen.limit() {
            report.add(
                Finding::new(Severity::Low, FindingKind::LocalServiceOff)
                    .at(Some(place))
                    .option("local-service")
                    .related(Some(limit)),
            );
            return LocalService::Off;
        }
        if !is_local {
            return LocalService::Off;
        }
        if is_host {
            return LocalService::Host;
        }
        if self.dns {
            report.add(
                Finding::new(Severity::Info, FindingKind::DnsLocalSubnets)
                    .at(Some(place))
                    .option("local-service"),
            );
        }
        LocalService::Subnets
    }

    /// Judges `listen-address`. `except-interface` is no excuse: the manual and the
    /// changelog disagree about which one wins.
    fn addresses(&mut self, report: &mut dyn Report) {
        for setting in named(self.files, "listen-address") {
            for item in setting.items() {
                let (address, zone) = item.cut(b'%');
                let Some(address) = address.address() else {
                    report.add(setting.finding(Severity::Medium, FindingKind::ValueMalformed));
                    continue;
                };
                let reach = match (self.policy.address_reach(address), zone) {
                    (Reach::Unknown, Some(zone)) => self.policy.interface_reach(Pattern::new(zone)),
                    (reach, _) => reach,
                };
                match reach {
                    Reach::Inside => {}
                    Reach::Unknown => {
                        let kind = FindingKind::InterfaceUnknown;
                        report.add(setting.finding(Severity::Medium, kind));
                    }
                    Reach::Outside => {
                        if self.dns {
                            report.add(setting.finding(self.severity(), FindingKind::DnsOutside));
                        }
                        let place = Some(setting.place);
                        self.dhcp(place, Scope::default(), report);
                        if self.tftp.is_some() {
                            self.tftp_outside(self.tftp, place, report);
                        }
                    }
                }
            }
        }
    }

    /// Judges the interfaces that `enable-tftp` names itself.
    fn tftp_interfaces(&self, report: &mut dyn Report) {
        for setting in named(self.files, "enable-tftp") {
            for item in setting.items() {
                match self.policy.interface_reach(interface_of_label(item)) {
                    Reach::Inside => {}
                    Reach::Unknown => {
                        let kind = FindingKind::InterfaceUnknown;
                        report.add(setting.finding(Severity::Medium, kind));
                    }
                    Reach::Outside => self.tftp_outside(Some(setting.place), None, report),
                }
            }
        }
    }

    /// Judges interfaces that DHCP treats as if they were another one.
    fn bridges(&mut self, report: &mut dyn Report) {
        if self.ranges.is_empty() {
            return;
        }
        for setting in named(self.files, "bridge-interface") {
            for alias in setting.items().skip(1) {
                match self.policy.interface_reach(interface_of_label(alias)) {
                    Reach::Inside => {}
                    Reach::Unknown => {
                        let kind = FindingKind::InterfaceUnknown;
                        report.add(setting.finding(Severity::Medium, kind));
                    }
                    Reach::Outside => self.dhcp(Some(setting.place), Scope::default(), report),
                }
            }
        }
    }

    fn dhcp_authoritative(&self, seen: &Seen, report: &mut dyn Report) {
        if self.ranges.is_empty() {
            return;
        }
        if let Some(place) = seen.place("dhcp-authoritative") {
            let severity = if self.dhcp_outside {
                Severity::Medium
            } else {
                Severity::Info
            };
            report.add(
                Finding::new(severity, FindingKind::DhcpAuthoritative)
                    .at(Some(place))
                    .option("dhcp-authoritative"),
            );
        }
    }

    /// Reports DHCP and router advertisements outside. `place` is the line that
    /// leads there.
    fn dhcp(&mut self, place: Option<Place>, off: Scope, report: &mut dyn Report) {
        let v4 = self.ranges.v4.filter(|_| !off.v4);
        let v6 = self.ranges.v6.filter(|_| !off.v6);
        if let Some(range) = v4.or(v6) {
            self.dhcp_outside = true;
            report.add(
                Finding::new(Severity::Medium, FindingKind::DhcpOutside)
                    .at(Some(range))
                    .option("dhcp-range")
                    .related(place),
            );
        }
        if let Some(router) = self.ranges.router.filter(|_| !off.v6) {
            report.add(
                Finding::new(Severity::Medium, FindingKind::RouterOutside)
                    .at(Some(router))
                    .related(place),
            );
        }
    }

    fn tftp_outside(&self, at: Option<Place>, related: Option<Place>, report: &mut dyn Report) {
        report.add(
            Finding::new(self.severity(), FindingKind::TftpOutside)
                .at(at)
                .option("enable-tftp")
                .related(related),
        );
    }

    /// Severity of a service that everybody outside can use.
    const fn severity(&self) -> Severity {
        if self.policy.has_firewall() {
            Severity::Low
        } else {
            Severity::High
        }
    }
}

/// `eth1` for the label `eth1:0`.
fn interface_of_label(item: Word<'_>) -> Pattern<'_> {
    Pattern::new(item.cut(b':').0)
}
