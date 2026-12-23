//! Checks of the MUD file itself.

use core::net::IpAddr;

use crate::acl::{Ace, Acl, AclType, Action, Defect, Direction, L4Match, TCP, UDP};
use crate::evaluate::{Effect, EntryRef, Reason};
use crate::file::{MudFile, SUPPORTED_VERSION};
use crate::finding::Finding;
use crate::network::IpFamily;
use crate::text::{https_authority, is_date_and_time, UrlProblem};

/// `cache-validity` range (RFC 8520 sections 3.5 and 7).
const CACHE_VALIDITY_RANGE: core::ops::RangeInclusive<u32> = 1..=168;
/// Recommended minimum of `cache-validity` (section 3.5).
const RECOMMENDED_CACHE_VALIDITY: u32 = 24;
/// Recommended maximum of `systeminfo` (section 3.7).
const MAX_SYSTEMINFO_CHARS: usize = 60;
/// Longest prefix that still counts as "any peer": an eighth of the address space. 2000::/3 is
/// all of today's global IPv6 unicast, and 0.0.0.0/0 can be written as two /1 prefixes.
/// Multicast (/4, /8), link-local (/10) and unique local (/7) prefixes are longer.
const MAX_ANY_PREFIX: u8 = 3;
/// Most ports a criterion may match to count as a limit: half of them. More is "any port"
/// written differently, for example 1 to 65535, `neq` 0 or `gte` 1024.
const MAX_LIMITED_PORTS: u32 = 32_768;

/// Which effects an access list can have, as a set of IP versions for each effect.
#[derive(Clone, Copy, Default)]
struct Effects {
    permit: u8,
    deny: u8,
}

impl Effects {
    fn of(acl: &Acl<'_>) -> Self {
        let mut effects = Self::default();
        for ace in acl.aces {
            let families = match acl.family().or(ace.ip.map(|ip| ip.family)) {
                Some(IpFamily::V4) => 0b01,
                Some(IpFamily::V6) => 0b10,
                None => 0b11,
            };
            match Effect::of(ace.action) {
                Ok(Effect::Permit) => effects.permit |= families,
                Ok(Effect::Deny) => effects.deny |= families,
                Err(_) => {}
            }
        }
        effects
    }

    const fn oppose(self, other: Self) -> bool {
        self.permit & other.deny != 0 || self.deny & other.permit != 0
    }

    const fn union(self, other: Self) -> Self {
        Self {
            permit: self.permit | other.permit,
            deny: self.deny | other.deny,
        }
    }
}

impl<'a> MudFile<'a> {
    /// Reports problems in the file, in a fixed order: file header, policies, access lists.
    ///
    /// No findings does not mean that the file is genuine, belongs to the device, or describes
    /// it completely. **The signature is not verified**; only its reference is looked at.
    ///
    /// If the version is not supported, the remaining checks still apply the rules of
    /// version 1.
    pub fn analyze(&self, mut report: impl FnMut(Finding<'a>)) {
        self.check_header(&mut report);
        if let Some(limit) = self.exceeded_limit() {
            report(Finding::LimitExceeded { limit });
            return;
        }
        for direction in Direction::ALL {
            self.check_policy(direction, &mut report);
        }
        for (index, acl) in self.acls.iter().enumerate() {
            self.check_acl(index, acl, &mut report);
        }
    }

    fn check_header(&self, report: &mut impl FnMut(Finding<'a>)) {
        if self.mud_version != SUPPORTED_VERSION {
            report(Finding::UnsupportedVersion {
                version: self.mud_version,
            });
        }
        let authority = https_authority(self.mud_url);
        match authority {
            Ok(_) => {}
            Err(UrlProblem::NotHttps) => report(Finding::MudUrlNotHttps),
            Err(UrlProblem::Invalid) => report(Finding::MudUrlInvalid),
        }
        if !is_date_and_time(self.last_update) {
            report(Finding::InvalidLastUpdate);
        }
        if let Some(hours) = self.cache_validity {
            if !CACHE_VALIDITY_RANGE.contains(&hours) {
                report(Finding::CacheValidityOutOfRange { hours });
            } else if hours < RECOMMENDED_CACHE_VALIDITY {
                report(Finding::CacheValidityShort { hours });
            }
        }
        if !self.is_supported {
            report(Finding::NotSupported);
        }
        if self
            .systeminfo
            .is_some_and(|text| text.chars().count() > MAX_SYSTEMINFO_CHARS)
        {
            report(Finding::SystemInfoTooLong);
        }
        match self.mud_signature.map(https_authority) {
            None => report(Finding::SignatureMissing),
            Some(Err(_)) => report(Finding::SignatureNotHttps),
            Some(Ok(signature)) => {
                if authority.is_ok_and(|authority| !authority.eq_ignore_ascii_case(signature)) {
                    report(Finding::SignatureOtherAuthority);
                }
            }
        }
        for name in self.extensions {
            report(Finding::ExtensionNotEvaluated { name });
        }
    }

    fn check_policy(&self, direction: Direction, report: &mut impl FnMut(Finding<'a>)) {
        let names = self.policy(direction);
        let has_no_entries = names.iter().all(|name| {
            self.find_acl(name)
                .is_ok_and(|(_, acl)| acl.aces.is_empty())
        });
        if has_no_entries {
            report(Finding::EmptyPolicy { direction });
        }
        let mut earlier = Effects::default();
        for (index, name) in names.iter().enumerate() {
            if names.iter().take(index).any(|other| other == name) {
                report(Finding::RepeatedReference { direction, name });
                continue;
            }
            match self.find_acl(name) {
                Ok((_, acl)) => {
                    let effects = Effects::of(acl);
                    if effects.oppose(earlier) {
                        report(Finding::OrderUnspecified { direction, name });
                    }
                    earlier = earlier.union(effects);
                }
                Err(Reason::MissingAcl(_)) => report(Finding::MissingAcl { direction, name }),
                // Several lists with this name: reported with the lists.
                Err(_) => {}
            }
        }
    }

    fn check_acl(&self, index: usize, acl: &Acl<'a>, report: &mut impl FnMut(Finding<'a>)) {
        if self.acls.iter().take(index).any(|other| other.name == acl.name) {
            report(Finding::DuplicateAclName { acl: index });
        }
        let is_used = |direction: Direction| self.policy(direction).contains(&acl.name);
        if !Direction::ALL.into_iter().any(is_used) {
            report(Finding::UnreferencedAcl { acl: index });
        }
        if matches!(acl.acl_type, Some(AclType::Other(_))) {
            report(Finding::UnsupportedAclType { acl: index });
        }
        for (ace_index, ace) in acl.aces.iter().enumerate() {
            let entry = EntryRef {
                acl: index,
                ace: ace_index,
            };
            check_entry(acl.family(), ace, entry, report);
            for direction in Direction::ALL.into_iter().filter(|d| is_used(*d)) {
                check_direction(ace, entry, direction, report);
            }
        }
    }
}

/// Checks that do not depend on the policy through which the entry applies.
fn check_entry<'a>(
    list: Option<IpFamily>,
    ace: &Ace<'a>,
    entry: EntryRef,
    report: &mut impl FnMut(Finding<'a>),
) {
    let (source, destination) = ace.ports();
    for (found, defect) in [
        (ace.has_family_conflict(list), Defect::FamilyConflict),
        (ace.has_protocol_conflict(), Defect::ProtocolConflict),
        (
            [source, destination]
                .into_iter()
                .flatten()
                .any(|port| port.is_inverted()),
            Defect::InvertedPortRange,
        ),
        (has_empty_name(ace), Defect::EmptyName),
    ] {
        if found {
            report(Finding::UnusableEntry { entry, defect });
        }
    }
    if let Some(name) = ace.unsupported_match {
        report(Finding::UnsupportedMatch { entry, name });
    }
    match ace.action {
        Action::Accept | Action::Drop => {}
        Action::Reject => report(Finding::RejectAction { entry }),
        Action::Other(name) => report(Finding::UnsupportedAction { entry, name }),
    }
    if uses_ip_address(ace) {
        report(Finding::IpAddressUsed { entry });
    }
    if ace.mud.count() > 1 {
        report(Finding::CombinedAbstractions { entry });
    }
}

/// The entry has a prefix, or an address where a name is expected. The YANG type of the DNS
/// names and of `manufacturer`, `inet:host`, allows both.
fn uses_ip_address(ace: &Ace<'_>) -> bool {
    let (source, destination) = dns_names(ace);
    ace.ip
        .is_some_and(|ip| ip.source.is_some() || ip.destination.is_some())
        || [ace.mud.manufacturer, source, destination]
            .into_iter()
            .flatten()
            .any(is_ip_address)
}

/// `inet:ip-address` of RFC 6991, which may end with a zone such as `%eth0`.
fn is_ip_address(host: &str) -> bool {
    let address = host.split_once('%').map_or(host, |(address, _zone)| address);
    address.parse::<IpAddr>().is_ok()
}

/// DNS names as (source, destination).
fn dns_names<'a>(ace: &Ace<'a>) -> (Option<&'a str>, Option<&'a str>) {
    match ace.ip {
        Some(ip) => (ip.source_dns, ip.destination_dns),
        None => (None, None),
    }
}

fn has_empty_name(ace: &Ace<'_>) -> bool {
    let (source, destination) = dns_names(ace);
    [
        ace.mud.manufacturer,
        ace.mud.model,
        ace.mud.controller,
        source,
        destination,
    ]
    .into_iter()
    .flatten()
    .any(str::is_empty)
}

/// Checks that depend on which side is the Thing.
fn check_direction<'a>(
    ace: &Ace<'a>,
    entry: EntryRef,
    direction: Direction,
    report: &mut impl FnMut(Finding<'a>),
) {
    let mut any_remote = ace.mud.count() == 0;
    if let Some(ip) = ace.ip {
        let sides = ip.sides(direction);
        if sides.thing_dns.is_some() {
            report(Finding::ThingSideDnsName { entry, direction });
        }
        if sides.thing_network.is_some() {
            report(Finding::ThingSideNetwork { entry, direction });
        }
        any_remote &= sides.remote_dns.is_none()
            && sides
                .remote_network
                .map_or(true, |network| network.prefix() <= MAX_ANY_PREFIX);
    }
    if any_remote && ace.action == Action::Accept && ace.unsupported_match.is_none() {
        report(if is_limited_service(ace) {
            Finding::AnyRemoteAccept { entry, direction }
        } else {
            Finding::BroadAccept { entry, direction }
        });
    }
}

/// The entry is limited to at most half of the ports, to ICMP, or to a protocol other than TCP
/// and UDP.
fn is_limited_service(ace: &Ace<'_>) -> bool {
    match ace.l4 {
        Some(L4Match::Icmp { .. }) => true,
        Some(L4Match::Tcp { .. } | L4Match::Udp { .. }) => {
            let (source, destination) = ace.ports();
            [source, destination]
                .into_iter()
                .flatten()
                .any(|port| port.count() <= MAX_LIMITED_PORTS)
        }
        None => ace
            .ip
            .and_then(|ip| ip.protocol)
            .is_some_and(|protocol| protocol != TCP && protocol != UDP),
    }
}
