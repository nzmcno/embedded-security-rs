//! Evaluation of an observed flow against a MUD file.
//!
//! Each criterion gives yes, no or unknown. The walk through the entries remembers every entry
//! that might have matched, and the first definite match, or the default, is final only if no
//! remembered entry could have changed it.

use core::fmt;

use crate::acl::{Ace, Acl, AclType, Action, Defect, Direction, L4Match, MudMatch, PortMatch};
use crate::file::{Limit, MudFile, SUPPORTED_VERSION};
use crate::flow::Flow;
use crate::network::IpFamily;
use crate::resolve::{Class, Membership, Resolver, DNS_CONTROLLER, NTP_CONTROLLER};
use crate::text::mud_url_authority;

/// What the caller knows about the signature of the MUD file. **This crate never verifies it.**
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SignatureStatus {
    /// Not verified, or not known. RFC 8520 section 13.2 requires a manager to stop here
    /// until an administrator approves.
    #[default]
    NotVerified,
    /// The caller verified the detached CMS signature over the exact bytes of the file and the
    /// certificate chain, as described in RFC 8520 section 13.2.
    VerifiedByCaller,
}

/// Position of an entry: index of the access list in [`MudFile::acls`] and of the entry in
/// [`Acl::aces`], both zero-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntryRef {
    /// Index of the access list.
    pub acl: usize,
    /// Index of the entry.
    pub ace: usize,
}

impl fmt::Display for EntryRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "access list {}, entry {}", self.acl, self.ace)
    }
}

/// What decided an outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Basis {
    /// An entry of the file.
    Entry(EntryRef),
    /// The default for DNS over UDP (RFC 8520 section 5 and Appendix A).
    DefaultDns,
    /// The default for NTP (RFC 8520 section 5 and Appendix A).
    DefaultNtp,
    /// No entry matches; what is not permitted is denied (RFC 8520 section 5).
    NotListed,
}

impl fmt::Display for Basis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entry(entry) => fmt::Display::fmt(entry, f),
            Self::DefaultDns => f.write_str("default rule for local dns"),
            Self::DefaultNtp => f.write_str("default rule for local ntp"),
            Self::NotListed => f.write_str("not listed"),
        }
    }
}

/// What is missing for a definite outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Reason<'a> {
    /// The direction of the flow is not known.
    Direction,
    /// It is not known who opened the TCP connection.
    Initiator,
    /// The IP protocol of the flow is not known.
    Protocol,
    /// The ports of the flow are not known.
    Ports,
    /// The ICMP type and code of the flow are not known.
    IcmpType,
    /// The resolver does not know the members of this class.
    Unresolved(Class<'a>),
    /// `same-manufacturer` needs the authority of the MUD URL, which is unusable.
    MudUrlAuthority,
    /// A policy refers to an access list that the file does not contain.
    MissingAcl(&'a str),
    /// A policy refers to a name that several access lists have.
    AmbiguousAcl(&'a str),
    /// An access list has a type that MUD files do not use.
    UnsupportedAclType(&'a str),
    /// An entry has a match node that the records cannot express.
    UnsupportedMatch(&'a str),
    /// A matching entry has an action other than accept, drop and reject.
    UnsupportedAction(&'a str),
    /// The criteria of an entry are invalid.
    UnusableMatch(Defect),
    /// The file has a `mud-version` other than 1.
    UnsupportedVersion(u32),
    /// The file is too large for this crate.
    LimitExceeded(Limit),
}

impl fmt::Display for Reason<'_> {
    /// Names come from the MUD file and are printed quoted and escaped.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direction => f.write_str("direction of the flow unknown"),
            Self::Initiator => f.write_str("initiator of the tcp connection unknown"),
            Self::Protocol => f.write_str("ip protocol of the flow unknown"),
            Self::Ports => f.write_str("ports of the flow unknown"),
            Self::IcmpType => f.write_str("icmp type of the flow unknown"),
            Self::Unresolved(class) => write!(f, "not resolved: {class}"),
            Self::MudUrlAuthority => f.write_str("mud url has no usable authority"),
            Self::MissingAcl(name) => write!(f, "access list {name:?} missing"),
            Self::AmbiguousAcl(name) => write!(f, "several access lists named {name:?}"),
            Self::UnsupportedAclType(name) => write!(f, "unsupported access list type {name:?}"),
            Self::UnsupportedMatch(name) => write!(f, "unsupported match {name:?}"),
            Self::UnsupportedAction(name) => write!(f, "unsupported action {name:?}"),
            Self::UnusableMatch(defect) => write!(f, "unusable match: {}", defect.describe()),
            Self::UnsupportedVersion(version) => write!(f, "unsupported mud version {version}"),
            Self::LimitExceeded(limit) => write!(f, "file too large: {limit}"),
        }
    }
}

/// Result for one direction of a flow.
///
/// The first two variants hold whatever the value of anything that is still unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome<'a> {
    /// The file describes such a flow. **This is no proof of good behaviour**: it does not say
    /// what the flow carries, nor that the file is genuine or belongs to this device.
    PermittedByFile(Basis),
    /// The file drops such a flow or does not list it. The device does something its
    /// description does not cover; the description may also be incomplete.
    NotPermittedByFile(Basis),
    /// Neither can be said. Do not treat this as either of the other two.
    Undetermined {
        /// What is missing. There may be more; supply it and evaluate again.
        reason: Reason<'a>,
        /// The entry in question, if the reason concerns one.
        entry: Option<EntryRef>,
    },
}

/// An [`Outcome`] with the signature status it depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub struct Evaluation<'a> {
    outcome: Outcome<'a>,
    signature: SignatureStatus,
}

impl<'a> Evaluation<'a> {
    /// The outcome.
    #[must_use]
    pub const fn outcome(&self) -> Outcome<'a> {
        self.outcome
    }

    /// The signature status that the caller stated.
    #[must_use]
    pub const fn signature(&self) -> SignatureStatus {
        self.signature
    }

    /// A sentence to show with the outcome, unless the caller verified the signature.
    #[must_use]
    pub const fn caveat(&self) -> Option<&'static str> {
        match self.signature {
            SignatureStatus::NotVerified => {
                Some("mud file signature not verified, the file may be forged or altered")
            }
            SignatureStatus::VerifiedByCaller => None,
        }
    }
}

impl fmt::Display for Evaluation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.outcome {
            Outcome::PermittedByFile(basis) => write!(f, "permitted by the mud file ({basis})")?,
            Outcome::NotPermittedByFile(basis) => {
                write!(f, "not permitted by the mud file ({basis})")?;
            }
            Outcome::Undetermined { reason, entry } => {
                write!(f, "undetermined: {reason}")?;
                if let Some(entry) = entry {
                    write!(f, " ({entry})")?;
                }
            }
        }
        if let Some(caveat) = self.caveat() {
            write!(f, "; {caveat}")?;
        }
        Ok(())
    }
}

/// Effect of an entry once it matches.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Effect {
    Permit,
    Deny,
}

impl Effect {
    /// The name of the action if it is not supported.
    pub(crate) const fn of(action: Action<'_>) -> Result<Self, &str> {
        match action {
            Action::Accept => Ok(Self::Permit),
            Action::Drop | Action::Reject => Ok(Self::Deny),
            Action::Other(name) => Err(name),
        }
    }
}

/// Three-valued result of a criterion.
#[derive(Clone, Copy)]
enum Match<'a> {
    Yes,
    No,
    Unknown(Reason<'a>),
}

impl Match<'_> {
    const fn known(matches: bool) -> Self {
        if matches {
            Self::Yes
        } else {
            Self::No
        }
    }

    const fn unusable(defect: Defect) -> Self {
        Self::Unknown(Reason::UnusableMatch(defect))
    }

    /// Conjunction. "No" wins over "unknown"; of two unknowns the first is kept.
    fn and(self, next: impl FnOnce() -> Self) -> Self {
        match self {
            Self::Yes => next(),
            Self::No => Self::No,
            Self::Unknown(reason) => match next() {
                Self::No => Self::No,
                Self::Yes | Self::Unknown(_) => Self::Unknown(reason),
            },
        }
    }
}

/// An entry, or a missing access list, that might have matched.
#[derive(Clone, Copy)]
struct Open<'a> {
    reason: Reason<'a>,
    entry: Option<EntryRef>,
}

/// The first open question with each possible effect.
#[derive(Clone, Copy)]
struct Pending<'a> {
    permit: Option<Open<'a>>,
    deny: Option<Open<'a>>,
}

impl<'a> Pending<'a> {
    /// Remembers an open question. `effect` is `None` if either effect is possible.
    fn record(&mut self, effect: Option<Effect>, reason: Reason<'a>, entry: Option<EntryRef>) {
        let open = Some(Open { reason, entry });
        if effect != Some(Effect::Deny) {
            self.permit = self.permit.or(open);
        }
        if effect != Some(Effect::Permit) {
            self.deny = self.deny.or(open);
        }
    }

    /// The outcome if `effect` is final, unless an open question could turn it around.
    fn settle(&self, effect: Effect, basis: Basis) -> Outcome<'a> {
        let (opposite, outcome) = match effect {
            Effect::Permit => (self.deny, Outcome::PermittedByFile(basis)),
            Effect::Deny => (self.permit, Outcome::NotPermittedByFile(basis)),
        };
        match opposite {
            Some(Open { reason, entry }) => Outcome::Undetermined { reason, entry },
            None => outcome,
        }
    }
}

/// An entry of RFC 8520 Appendix A, for both IP versions.
const fn default_entry(controller: &'static str, port: u16, direction: Direction) -> Ace<'static> {
    let remote = Some(PortMatch::Eq(port));
    let (source, destination) = match direction {
        Direction::FromDevice => (None, remote),
        Direction::ToDevice => (remote, None),
    };
    Ace::new("default", Action::Accept)
        .with_mud(MudMatch::new().with_controller(controller))
        .with_l4(L4Match::Udp {
            source,
            destination,
        })
}

impl<'a> MudFile<'a> {
    /// Checks one direction of an observed flow against this file.
    ///
    /// Entries are tried in order and the first match decides; then the DNS and NTP defaults
    /// apply; everything else is not permitted (RFC 8520 section 5). Anything that cannot be
    /// resolved and could change the result gives [`Outcome::Undetermined`].
    ///
    /// `signature` is what the caller knows about the file's signature. It does not change the
    /// outcome but is part of the result.
    pub fn evaluate<R: Resolver + ?Sized>(
        &self,
        flow: &Flow,
        resolver: &R,
        signature: SignatureStatus,
    ) -> Evaluation<'a> {
        Evaluation {
            outcome: self.outcome(flow, resolver),
            signature,
        }
    }

    fn outcome<R: Resolver + ?Sized>(&self, flow: &Flow, resolver: &R) -> Outcome<'a> {
        let undetermined = |reason| Outcome::Undetermined {
            reason,
            entry: None,
        };
        if self.mud_version != SUPPORTED_VERSION {
            return undetermined(Reason::UnsupportedVersion(self.mud_version));
        }
        if let Some(limit) = self.exceeded_limit() {
            return undetermined(Reason::LimitExceeded(limit));
        }
        let Some(direction) = flow.direction() else {
            return undetermined(Reason::Direction);
        };

        let query = Query {
            mud_url: self.mud_url,
            direction,
            flow,
            resolver,
        };
        let mut pending = Pending {
            permit: None,
            deny: None,
        };

        for name in self.policy(direction) {
            let (acl_index, acl) = match self.find_acl(name) {
                Ok(found) => found,
                Err(reason) => {
                    // The list could contain anything.
                    pending.record(None, reason, None);
                    continue;
                }
            };
            for (ace_index, ace) in acl.aces.iter().enumerate() {
                let entry = EntryRef {
                    acl: acl_index,
                    ace: ace_index,
                };
                match (query.entry(acl, ace), Effect::of(ace.action)) {
                    (Match::No, _) => {}
                    (Match::Unknown(reason), effect) => {
                        pending.record(effect.ok(), reason, Some(entry));
                    }
                    (Match::Yes, Ok(effect)) => {
                        return pending.settle(effect, Basis::Entry(entry));
                    }
                    (Match::Yes, Err(name)) => {
                        pending.record(None, Reason::UnsupportedAction(name), Some(entry));
                    }
                }
            }
        }

        for (controller, port, basis) in [
            (DNS_CONTROLLER, 53, Basis::DefaultDns),
            (NTP_CONTROLLER, 123, Basis::DefaultNtp),
        ] {
            let ace = default_entry(controller, port, direction);
            match query.criteria(None, &ace) {
                Match::Yes => return pending.settle(Effect::Permit, basis),
                Match::No => {}
                Match::Unknown(reason) => pending.record(Some(Effect::Permit), reason, None),
            }
        }
        pending.settle(Effect::Deny, Basis::NotListed)
    }
}

/// Everything an entry is compared with.
struct Query<'q, 'a, R: ?Sized> {
    mud_url: &'a str,
    direction: Direction,
    flow: &'q Flow,
    resolver: &'q R,
}

impl<'a, R: Resolver + ?Sized> Query<'_, 'a, R> {
    fn entry(&self, acl: &Acl<'a>, ace: &Ace<'a>) -> Match<'a> {
        let acl_type = match acl.acl_type {
            Some(AclType::Other(name)) => Match::Unknown(Reason::UnsupportedAclType(name)),
            _ => Match::Yes,
        };
        acl_type.and(|| self.criteria(acl.family(), ace))
    }

    /// Criteria on the packet come first, so that the resolver is only asked if they do not
    /// exclude the entry.
    fn criteria(&self, list: Option<IpFamily>, ace: &Ace<'a>) -> Match<'a> {
        self.addresses(list, ace)
            .and(|| self.protocol(ace))
            .and(|| self.transport(ace))
            .and(|| match ace.unsupported_match {
                Some(name) => Match::Unknown(Reason::UnsupportedMatch(name)),
                None => Match::Yes,
            })
            .and(|| self.dns_names(ace))
            .and(|| self.abstractions(&ace.mud))
    }

    fn addresses(&self, list: Option<IpFamily>, ace: &Ace<'a>) -> Match<'a> {
        if ace.has_family_conflict(list) {
            return Match::unusable(Defect::FamilyConflict);
        }
        let family = ace.ip.map(|ip| ip.family).or(list);
        if family.is_some_and(|family| family != self.flow.family()) {
            return Match::No;
        }
        let Some(ip) = ace.ip else {
            return Match::Yes;
        };
        let sides = ip.sides(self.direction);
        Match::known(
            sides
                .thing_network
                .map_or(true, |network| network.contains(self.flow.thing()))
                && sides
                    .remote_network
                    .map_or(true, |network| network.contains(self.flow.remote())),
        )
    }

    fn protocol(&self, ace: &Ace<'a>) -> Match<'a> {
        if ace.has_protocol_conflict() {
            return Match::unusable(Defect::ProtocolConflict);
        }
        let required = match (ace.l4, ace.ip) {
            (Some(l4), _) => Some(l4.protocol(self.flow.family())),
            (None, Some(ip)) => ip.protocol,
            (None, None) => None,
        };
        match (required, self.flow.protocol()) {
            (None, _) => Match::Yes,
            (Some(_), None) => Match::Unknown(Reason::Protocol),
            (Some(required), Some(actual)) => Match::known(required == actual),
        }
    }

    fn transport(&self, ace: &Ace<'a>) -> Match<'a> {
        match ace.l4 {
            None => Match::Yes,
            Some(L4Match::Icmp { icmp_type, code }) => self.icmp(icmp_type, code),
            Some(L4Match::Tcp {
                direction_initiated,
                ..
            }) => self.ports(ace).and(|| self.initiated(direction_initiated)),
            Some(L4Match::Udp { .. }) => self.ports(ace),
        }
    }

    fn icmp(&self, icmp_type: Option<u8>, code: Option<u8>) -> Match<'a> {
        if icmp_type.is_none() && code.is_none() {
            return Match::Yes;
        }
        match self.flow.icmp() {
            None => Match::Unknown(Reason::IcmpType),
            Some((actual_type, actual_code)) => Match::known(
                icmp_type.map_or(true, |t| t == actual_type)
                    && code.map_or(true, |c| c == actual_code),
            ),
        }
    }

    fn ports(&self, ace: &Ace<'a>) -> Match<'a> {
        let (source, destination) = ace.ports();
        let (actual_source, actual_destination) = match (self.flow.ports(), self.direction) {
            (None, _) => (None, None),
            (Some((thing, remote)), Direction::FromDevice) => (Some(thing), Some(remote)),
            (Some((thing, remote)), Direction::ToDevice) => (Some(remote), Some(thing)),
        };
        port(source, actual_source).and(|| port(destination, actual_destination))
    }

    fn initiated(&self, required: Option<Direction>) -> Match<'a> {
        match (required, self.flow.initiator()) {
            (None, _) => Match::Yes,
            (Some(_), None) => Match::Unknown(Reason::Initiator),
            (Some(required), Some(actual)) => Match::known(required == actual),
        }
    }

    fn dns_names(&self, ace: &Ace<'a>) -> Match<'a> {
        let Some(ip) = ace.ip else {
            return Match::Yes;
        };
        let sides = ip.sides(self.direction);
        let thing = match sides.thing_dns {
            Some(_) => Match::unusable(Defect::ThingSideDnsName),
            None => Match::Yes,
        };
        thing.and(|| match sides.remote_dns {
            Some(name) => self.member(Class::DnsName(name)),
            None => Match::Yes,
        })
    }

    fn abstractions(&self, mud: &MudMatch<'a>) -> Match<'a> {
        let classes = [
            mud.manufacturer.map(Class::Manufacturer),
            mud.model.map(Class::Model),
            mud.local_networks.then_some(Class::LocalNetworks),
            mud.controller.map(Class::Controller),
            mud.my_controller.then_some(Class::MyController {
                mud_url: self.mud_url,
            }),
        ];
        let mut result = Match::Yes;
        for class in classes.into_iter().flatten() {
            result = result.and(|| self.member(class));
        }
        if mud.same_manufacturer {
            result = result.and(|| match mud_url_authority(self.mud_url) {
                Some(authority) => self.member(Class::SameManufacturer { authority }),
                None => Match::Unknown(Reason::MudUrlAuthority),
            });
        }
        result
    }

    fn member(&self, class: Class<'a>) -> Match<'a> {
        if class.has_empty_name() {
            return Match::unusable(Defect::EmptyName);
        }
        match self.resolver.lookup(class, self.flow.remote()) {
            Membership::Member => Match::Yes,
            Membership::NotMember => Match::No,
            Membership::Unknown => Match::Unknown(Reason::Unresolved(class)),
        }
    }
}

fn port<'a>(criterion: Option<PortMatch>, actual: Option<u16>) -> Match<'a> {
    match (criterion, actual) {
        (None, _) => Match::Yes,
        (Some(criterion), _) if criterion.is_any() => Match::Yes,
        (Some(criterion), _) if criterion.is_inverted() => {
            Match::unusable(Defect::InvertedPortRange)
        }
        (Some(_), None) => Match::Unknown(Reason::Ports),
        (Some(criterion), Some(actual)) => Match::known(criterion.matches(actual)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    const REASON: Reason<'static> = Reason::Ports;

    fn code(result: Match<'_>) -> u8 {
        match result {
            Match::Yes => 1,
            Match::No => 0,
            Match::Unknown(_) => 2,
        }
    }

    #[test]
    fn conjunction_table() {
        let values = [Match::Yes, Match::No, Match::Unknown(REASON)];
        let expected = [[1, 0, 2], [0, 0, 0], [2, 0, 2]];
        for (left, row) in values.into_iter().zip(expected) {
            for (right, result) in values.into_iter().zip(row) {
                assert_eq!(code(left.and(|| right)), result);
            }
        }
    }

    #[test]
    fn conjunction_keeps_the_first_reason() {
        let both = Match::Unknown(Reason::Initiator).and(|| Match::Unknown(Reason::Ports));
        assert!(matches!(both, Match::Unknown(Reason::Initiator)));
    }

    #[test]
    fn open_questions_matter_only_if_they_oppose_the_result() {
        let listed = Basis::NotListed;
        let mut pending = Pending {
            permit: None,
            deny: None,
        };
        assert_eq!(
            pending.settle(Effect::Permit, listed),
            Outcome::PermittedByFile(listed)
        );
        pending.record(Some(Effect::Permit), Reason::Ports, None);
        assert_eq!(
            pending.settle(Effect::Permit, listed),
            Outcome::PermittedByFile(listed)
        );
        assert_eq!(
            pending.settle(Effect::Deny, listed),
            Outcome::Undetermined {
                reason: Reason::Ports,
                entry: None
            }
        );
        // An unknown effect opposes both results; the earlier question is reported.
        pending.record(None, Reason::Protocol, None);
        assert_eq!(
            pending.settle(Effect::Permit, listed),
            Outcome::Undetermined {
                reason: Reason::Protocol,
                entry: None
            }
        );
        assert_eq!(
            pending.settle(Effect::Deny, listed),
            Outcome::Undetermined {
                reason: Reason::Ports,
                entry: None
            }
        );
    }

    #[test]
    fn display_carries_the_caveat() {
        let entry = EntryRef { acl: 0, ace: 2 };
        let evaluation = |outcome, signature| Evaluation { outcome, signature }.to_string();
        assert_eq!(
            evaluation(
                Outcome::PermittedByFile(Basis::Entry(entry)),
                SignatureStatus::NotVerified
            ),
            "permitted by the mud file (access list 0, entry 2); \
             mud file signature not verified, the file may be forged or altered"
        );
        assert_eq!(
            evaluation(
                Outcome::Undetermined {
                    reason: Reason::Unresolved(Class::LocalNetworks),
                    entry: Some(entry)
                },
                SignatureStatus::VerifiedByCaller
            ),
            "undetermined: not resolved: local-networks (access list 0, entry 2)"
        );
    }
}
