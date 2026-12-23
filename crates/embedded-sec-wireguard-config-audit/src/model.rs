//! What is kept of a configuration for the checks that need all of it.
//!
//! Neither the private key nor a preshared key is part of it.

use crate::checks;
use crate::field::Field;
use crate::finding::{Finding, FindingKind, Findings, Location, Severity};
use crate::key::{KeyStatus, PublicKey};
use crate::prefix::{Family, Prefix};
use crate::value::{EndpointError, Host};

/// Smallest and largest MTU that WireGuard for Windows accepts.
const MTU_RANGE: core::ops::RangeInclusive<u32> = 576..=65_535;

/// Who sets the routes to the peers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Routing {
    /// wg-quick, from `AllowedIPs`.
    Automatic,
    /// Something this crate does not see.
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Port {
    Random,
    Fixed,
    /// Given, but reported as unreadable.
    Unreadable,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Endpoint {
    None,
    Known(Host),
    /// Given, but reported as unreadable.
    Unreadable,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Keepalive {
    Off,
    On,
    /// Given, but reported as unreadable.
    Unreadable,
}

/// Places of a finding that is reported once.
#[derive(Clone, Copy)]
pub(crate) struct Tally {
    first: Option<Location>,
    count: u32,
}

impl Tally {
    const NONE: Self = Self {
        first: None,
        count: 0,
    };

    pub(crate) fn add(&mut self, location: Location) {
        if self.first.is_none() {
            self.first = Some(location);
        }
        self.count = self.count.saturating_add(1);
    }

    const fn is_none(&self) -> bool {
        self.first.is_none()
    }

    fn report<const F: usize>(
        self,
        severity: Severity,
        kind: FindingKind,
        findings: &mut Findings<F>,
    ) {
        if let Some(first) = self.first {
            findings.push(Finding::new(severity, kind, first).counted(self.count));
        }
    }
}

/// The interface, as far as the final checks need it.
pub(crate) struct Interface {
    /// The section, or the whole configuration if there is none.
    pub(crate) location: Location,
    /// The text has peers only, so the interface is configured elsewhere.
    pub(crate) is_elsewhere: bool,
    pub(crate) private_key_given: bool,
    /// Whether an address is expected. It is not a setting of `wg`.
    pub(crate) needs_address: bool,
    pub(crate) port: Port,
    pub(crate) routing: Routing,
    /// An MTU below 1280.
    pub(crate) small_mtu: Option<Location>,
    pub(crate) uses_ipv6: bool,
    pub(crate) has_dns_server: bool,
    pub(crate) search_domains: Tally,
    /// In the order of [`HOOKS`].
    hooks: [Tally; 4],
}

const HOOKS: [Field; 4] = [
    Field::PreUp,
    Field::PostUp,
    Field::PreDown,
    Field::PostDown,
];

impl Interface {
    pub(crate) fn add_hook(&mut self, field: Field, location: Location) {
        for (tally, hook) in self.hooks.iter_mut().zip(HOOKS) {
            if hook == field {
                tally.add(location);
            }
        }
    }

    /// `true` if commands run while the interface comes up.
    fn has_start_hook(&self) -> bool {
        self.hooks.iter().take(2).any(|tally| !tally.is_none())
    }

    fn check<const F: usize>(&self, findings: &mut Findings<F>) {
        if self.is_elsewhere {
            findings.report(Severity::Low, FindingKind::InterfaceMissing, self.location);
        } else if !self.private_key_given {
            // wg-quick(8) shows a PreUp command that sets the key.
            let severity = if self.has_start_hook() {
                Severity::Low
            } else {
                Severity::High
            };
            findings.report(severity, FindingKind::PrivateKeyMissing, self.location);
        }
        if self.needs_address {
            findings.report(Severity::Low, FindingKind::AddressMissing, self.location);
        }
        if let Some(location) = self.small_mtu.filter(|_| self.uses_ipv6) {
            findings.report(Severity::Medium, FindingKind::MtuTooSmallForIpv6, location);
        }
        if !self.has_dns_server {
            self.search_domains
                .report(Severity::Low, FindingKind::DnsWithoutServer, findings);
        }
        for (tally, hook) in self.hooks.iter().zip(HOOKS) {
            tally.report(Severity::Info, FindingKind::Hook(hook), findings);
        }
    }
}

/// A peer.
#[derive(Clone, Copy)]
pub(crate) struct Peer {
    pub(crate) location: Location,
    pub(crate) public_key: PublicKey,
    pub(crate) endpoint: Endpoint,
    /// Slot of the first peer with the same public key.
    pub(crate) identity: u16,
    keepalive: Keepalive,
    public_key_given: bool,
    /// Has a prefix, or an entry that was reported as unreadable.
    has_prefixes: bool,
}

impl Peer {
    const fn new(location: Location) -> Self {
        Self {
            location,
            public_key: PublicKey::MISSING,
            endpoint: Endpoint::None,
            identity: 0,
            keepalive: Keepalive::Off,
            public_key_given: false,
            has_prefixes: false,
        }
    }
}

/// An entry of `AllowedIPs`.
#[derive(Clone, Copy)]
pub(crate) struct Entry {
    /// See [`Prefix`].
    pub(crate) bits: u128,
    pub(crate) len: u8,
    pub(crate) family: Family,
    /// Slot of the peer.
    pub(crate) slot: u16,
    pub(crate) location: Location,
}

impl Entry {
    const EMPTY: Self = Self {
        bits: 0,
        len: 0,
        family: Family::V4,
        slot: 0,
        location: Location::NONE,
    };
}

/// The peer whose settings are being read.
struct OpenPeer {
    peer: Peer,
    /// `None` if there are too many peers.
    slot: Option<u16>,
}

/// A configuration of at most `P` peers and `A` prefixes.
pub(crate) struct Model<const P: usize, const A: usize> {
    pub(crate) interface: Interface,
    peers: [Peer; P],
    peers_stored: usize,
    /// Peers seen, stored or not.
    peer_count: u32,
    open: Option<OpenPeer>,
    entries: [Entry; A],
    entries_stored: usize,
    /// Every prefix was readable and is stored.
    is_complete: bool,
    extra_peers: Tally,
    extra_entries: Tally,
    named_endpoints: Tally,
    without_endpoint: Tally,
    without_keepalive: Tally,
}

impl<const P: usize, const A: usize> Model<P, A> {
    pub(crate) const fn new() -> Self {
        Self {
            interface: Interface {
                location: Location::NONE,
                is_elsewhere: false,
                private_key_given: false,
                needs_address: false,
                port: Port::Random,
                routing: Routing::Other,
                small_mtu: None,
                uses_ipv6: false,
                has_dns_server: false,
                search_domains: Tally::NONE,
                hooks: [Tally::NONE; 4],
            },
            peers: [Peer::new(Location::NONE); P],
            peers_stored: 0,
            peer_count: 0,
            open: None,
            entries: [Entry::EMPTY; A],
            entries_stored: 0,
            is_complete: true,
            extra_peers: Tally::NONE,
            extra_entries: Tally::NONE,
            named_endpoints: Tally::NONE,
            without_endpoint: Tally::NONE,
            without_keepalive: Tally::NONE,
        }
    }

    pub(crate) fn set_private_key<const F: usize>(
        &mut self,
        status: KeyStatus,
        location: Location,
        findings: &mut Findings<F>,
    ) {
        self.interface.private_key_given = status != KeyStatus::Missing;
        let kind = match status {
            KeyStatus::AllZero => FindingKind::PrivateKeyZero,
            KeyStatus::Malformed => FindingKind::ValueMalformed(Field::PrivateKey),
            KeyStatus::PublishedExample => FindingKind::PrivateKeyExample,
            KeyStatus::Missing | KeyStatus::Set => return,
        };
        findings.report(Severity::High, kind, location);
    }

    pub(crate) fn set_mtu<const F: usize>(
        &mut self,
        mtu: u32,
        location: Location,
        findings: &mut Findings<F>,
    ) {
        if !MTU_RANGE.contains(&mtu) {
            let kind = FindingKind::ValueOutOfRange(Field::Mtu);
            findings.report(Severity::Medium, kind, location);
        }
        // RFC 8200, section 5.
        self.interface.small_mtu = (mtu < 1280).then_some(location);
    }

    /// Starts a peer and ends the one before. Returns its location.
    pub(crate) fn open_peer<const F: usize>(
        &mut self,
        line: u32,
        findings: &mut Findings<F>,
    ) -> Location {
        self.close_peer(findings);
        self.peer_count = self.peer_count.saturating_add(1);
        let location = Location::new(line, self.peer_count);
        let slot = if self.peers_stored < P {
            u16::try_from(self.peers_stored).ok()
        } else {
            None
        };
        if slot.is_none() {
            self.extra_peers.add(location);
        }
        self.open = Some(OpenPeer {
            peer: Peer::new(location),
            slot,
        });
        location
    }

    pub(crate) fn set_public_key<const F: usize>(
        &mut self,
        key: PublicKey,
        location: Location,
        findings: &mut Findings<F>,
    ) {
        if let Some(open) = &mut self.open {
            open.peer.public_key = key;
            open.peer.public_key_given = key.status() != KeyStatus::Missing;
        }
        let kind = match key.status() {
            KeyStatus::AllZero => FindingKind::PublicKeyZero,
            KeyStatus::Malformed => FindingKind::ValueMalformed(Field::PublicKey),
            KeyStatus::PublishedExample => FindingKind::PublicKeyExample,
            KeyStatus::Missing | KeyStatus::Set => return,
        };
        findings.report(Severity::High, kind, location);
    }

    pub(crate) fn set_endpoint<const F: usize>(
        &mut self,
        endpoint: Result<Host, EndpointError>,
        location: Location,
        findings: &mut Findings<F>,
    ) {
        if let Some(open) = &mut self.open {
            open.peer.endpoint = match endpoint {
                Ok(host) => Endpoint::Known(host),
                Err(_) => Endpoint::Unreadable,
            };
        }
        let kind = match endpoint {
            Ok(_) => return,
            Err(EndpointError::Malformed) => FindingKind::ValueMalformed(Field::Endpoint),
            Err(EndpointError::PortMissing) => FindingKind::EndpointWithoutPort,
            Err(EndpointError::PortOutOfRange) => FindingKind::ValueOutOfRange(Field::Endpoint),
            Err(EndpointError::BareIpv6) => FindingKind::EndpointBareIpv6,
            Err(EndpointError::Unusable) => FindingKind::EndpointUnusable,
        };
        findings.report(Severity::Medium, kind, location);
    }

    pub(crate) fn set_keepalive(&mut self, seconds: u16) {
        if let Some(open) = &mut self.open {
            open.peer.keepalive = if seconds == 0 {
                Keepalive::Off
            } else {
                Keepalive::On
            };
        }
    }

    pub(crate) fn add_prefix<const F: usize>(
        &mut self,
        prefix: Prefix,
        location: Location,
        findings: &mut Findings<F>,
    ) {
        if prefix.had_host_bits {
            findings.report(Severity::Low, FindingKind::PrefixHostBits, location);
        }
        if prefix.family == Family::V6 {
            self.interface.uses_ipv6 = true;
        }
        let Some(open) = &mut self.open else {
            return;
        };
        open.peer.has_prefixes = true;
        let Some(slot) = open.slot else {
            // Reported with the peer.
            self.is_complete = false;
            return;
        };
        if let Some(entry) = self.entries.get_mut(self.entries_stored) {
            *entry = Entry {
                bits: prefix.bits,
                len: prefix.len,
                family: prefix.family,
                slot,
                location,
            };
            self.entries_stored += 1;
        } else {
            self.extra_entries.add(location);
            self.is_complete = false;
        }
    }

    /// Notes that a value was given, although it was reported as empty or
    /// unreadable. Nothing is then said to be missing.
    pub(crate) fn note_unreadable(&mut self, field: Field) {
        match field {
            Field::PrivateKey => self.interface.private_key_given = true,
            Field::Address => self.interface.needs_address = false,
            Field::ListenPort => self.interface.port = Port::Unreadable,
            Field::Dns => self.interface.has_dns_server = true,
            _ => {}
        }
        let Some(open) = &mut self.open else {
            return;
        };
        match field {
            Field::PublicKey => open.peer.public_key_given = true,
            Field::Endpoint => open.peer.endpoint = Endpoint::Unreadable,
            Field::PersistentKeepalive => open.peer.keepalive = Keepalive::Unreadable,
            Field::AllowedIps => {
                open.peer.has_prefixes = true;
                self.is_complete = false;
            }
            _ => {}
        }
    }

    /// Checks the current peer, if any, and stores it.
    pub(crate) fn close_peer<const F: usize>(&mut self, findings: &mut Findings<F>) {
        let Some(OpenPeer { mut peer, slot }) = self.open.take() else {
            return;
        };
        let location = peer.location;
        if !peer.public_key_given {
            findings.report(Severity::High, FindingKind::PublicKeyMissing, location);
        }
        if !peer.has_prefixes {
            if peer.endpoint == Endpoint::None {
                findings.report(Severity::Medium, FindingKind::PeerUnreachable, location);
            } else {
                findings.report(Severity::Low, FindingKind::PeerWithoutPrefixes, location);
            }
        }
        match peer.endpoint {
            Endpoint::None => self.without_endpoint.add(location),
            Endpoint::Known(host) => {
                if host == Host::Name {
                    self.named_endpoints.add(location);
                }
                if peer.keepalive == Keepalive::Off {
                    self.without_keepalive.add(location);
                }
            }
            Endpoint::Unreadable => {}
        }

        let earlier = self
            .peers
            .iter()
            .take(self.peers_stored)
            .find(|earlier| earlier.public_key.is_same_key(&peer.public_key))
            .map(|earlier| (earlier.identity, earlier.location));
        if let Some((_, first)) = earlier {
            let finding = Finding::new(Severity::Medium, FindingKind::PeerRepeated, location);
            findings.push(finding.related_to(first));
        }
        if let Some(slot) = slot {
            peer.identity = earlier.map_or(slot, |(identity, _)| identity);
            if let Some(stored) = self.peers.get_mut(self.peers_stored) {
                *stored = peer;
                self.peers_stored += 1;
            }
        }
    }

    /// Runs the checks that need the whole configuration.
    pub(crate) fn finish<const F: usize>(&mut self, findings: &mut Findings<F>) {
        self.close_peer(findings);

        self.extra_peers
            .report(Severity::High, FindingKind::TooManyPeers, findings);
        self.extra_entries
            .report(Severity::High, FindingKind::TooManyPrefixes, findings);

        // An empty text is no list of peers.
        self.interface.is_elsewhere &= self.peer_count > 0;
        self.interface.check(findings);
        if self.peer_count == 0 {
            findings.report(Severity::Low, FindingKind::NoPeers, Location::NONE);
        }
        if self.interface.port == Port::Random && !self.interface.is_elsewhere {
            self.without_endpoint
                .report(Severity::Medium, FindingKind::PortRandom, findings);
        }

        // Both lengths are at most the capacity.
        let peers = self.peers.get(..self.peers_stored).unwrap_or(&[]);
        let entries = self
            .entries
            .get_mut(..self.entries_stored)
            .unwrap_or(&mut []);
        checks::sort(entries);
        checks::check_precedence(peers, entries, findings);
        checks::check_routes(
            peers,
            entries,
            self.interface.routing,
            self.is_complete,
            findings,
        );

        self.named_endpoints
            .report(Severity::Info, FindingKind::EndpointName, findings);
        self.without_keepalive
            .report(Severity::Info, FindingKind::KeepaliveOff, findings);
    }
}
