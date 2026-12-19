//! Typed findings with evidence, and the bounded output buffer.

use core::fmt;
use core::net::Ipv4Addr;

use crate::mac::MacAddr;
use crate::packet::Operation;

/// An observation worth reporting. Findings are indicators, not proof:
/// proxy ARP, gateway failover (VRRP/HSRP), DHCP reassignment and bridges
/// can produce them legitimately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding {
    /// Inconsistent mapping observed: an IP previously bound to one MAC was
    /// claimed by another MAC within the binding TTL. A possible ARP
    /// spoofing indicator, also caused by address conflicts or failover.
    InconsistentMapping {
        /// The IPv4 address.
        ip: Ipv4Addr,
        /// MAC of the previous binding.
        previous_mac: MacAddr,
        /// MAC now claiming the address.
        observed_mac: MacAddr,
        /// When the previous binding was first seen.
        previous_first_seen_ms: u64,
        /// When the previous binding was last seen.
        previous_last_seen_ms: u64,
        /// Observation time.
        at_ms: u64,
    },
    /// One MAC is currently bound to at least `threshold` IPv4 addresses.
    MacClaimsManyIps {
        /// The MAC address.
        mac: MacAddr,
        /// Number of non-stale bindings with this MAC.
        ip_count: u16,
        /// Configured threshold.
        threshold: u16,
        /// The address claimed by the triggering packet.
        latest_ip: Ipv4Addr,
        /// Observation time.
        at_ms: u64,
    },
    /// Sender IP equals target IP (gratuitous ARP / ARP Announcement).
    GratuitousArp {
        /// Announced address.
        ip: Ipv4Addr,
        /// Announcing MAC.
        mac: MacAddr,
        /// Request or reply.
        operation: Operation,
        /// Observation time.
        at_ms: u64,
    },
    /// Sender IP `0.0.0.0`: an address-conflict probe (RFC 5227 §2.1.1).
    /// Probes never create bindings.
    Probe {
        /// Probing MAC.
        sender_mac: MacAddr,
        /// Address being probed.
        target_ip: Ipv4Addr,
        /// Observation time.
        at_ms: u64,
    },
    /// A non-gratuitous reply without a matching request seen within the
    /// request window (only when request tracking is enabled).
    UnsolicitedReply {
        /// Replying address.
        sender_ip: Ipv4Addr,
        /// Replying MAC.
        sender_mac: MacAddr,
        /// Address the reply was sent to.
        target_ip: Ipv4Addr,
        /// MAC the reply was sent to.
        target_mac: MacAddr,
        /// Observation time.
        at_ms: u64,
    },
    /// The Ethernet source address differs from the ARP sender hardware
    /// address (reported only when the Ethernet header was supplied).
    EthernetSenderMismatch {
        /// Ethernet source address.
        ethernet_src: MacAddr,
        /// ARP sender hardware address.
        arp_sender: MacAddr,
        /// ARP sender protocol address.
        sender_ip: Ipv4Addr,
        /// Observation time.
        at_ms: u64,
    },
    /// The ARP sender hardware address is a group (multicast/broadcast) or
    /// all-zero address. No binding is created.
    InvalidSenderMac {
        /// The invalid sender hardware address.
        sender_mac: MacAddr,
        /// ARP sender protocol address.
        sender_ip: Ipv4Addr,
        /// Observation time.
        at_ms: u64,
    },
    /// An operation code other than request/reply. No binding is created.
    UnknownOperation {
        /// Wire operation code.
        code: u16,
        /// ARP sender hardware address.
        sender_mac: MacAddr,
        /// Observation time.
        at_ms: u64,
    },
}

/// Discriminant of a [`Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// [`Finding::InconsistentMapping`].
    InconsistentMapping,
    /// [`Finding::MacClaimsManyIps`].
    MacClaimsManyIps,
    /// [`Finding::GratuitousArp`].
    GratuitousArp,
    /// [`Finding::Probe`].
    Probe,
    /// [`Finding::UnsolicitedReply`].
    UnsolicitedReply,
    /// [`Finding::EthernetSenderMismatch`].
    EthernetSenderMismatch,
    /// [`Finding::InvalidSenderMac`].
    InvalidSenderMac,
    /// [`Finding::UnknownOperation`].
    UnknownOperation,
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InconsistentMapping => "inconsistent ip-to-mac mapping observed",
            Self::MacClaimsManyIps => "one mac claims many ip addresses",
            Self::GratuitousArp => "gratuitous arp",
            Self::Probe => "arp probe",
            Self::UnsolicitedReply => "arp reply without prior request",
            Self::EthernetSenderMismatch => "ethernet source differs from arp sender",
            Self::InvalidSenderMac => "invalid arp sender mac",
            Self::UnknownOperation => "unknown arp operation",
        })
    }
}

impl Finding {
    /// Kind of finding.
    #[must_use]
    pub const fn kind(&self) -> FindingKind {
        match self {
            Self::InconsistentMapping { .. } => FindingKind::InconsistentMapping,
            Self::MacClaimsManyIps { .. } => FindingKind::MacClaimsManyIps,
            Self::GratuitousArp { .. } => FindingKind::GratuitousArp,
            Self::Probe { .. } => FindingKind::Probe,
            Self::UnsolicitedReply { .. } => FindingKind::UnsolicitedReply,
            Self::EthernetSenderMismatch { .. } => FindingKind::EthernetSenderMismatch,
            Self::InvalidSenderMac { .. } => FindingKind::InvalidSenderMac,
            Self::UnknownOperation { .. } => FindingKind::UnknownOperation,
        }
    }

    /// Observation time.
    #[must_use]
    pub const fn at_ms(&self) -> u64 {
        match self {
            Self::InconsistentMapping { at_ms, .. }
            | Self::MacClaimsManyIps { at_ms, .. }
            | Self::GratuitousArp { at_ms, .. }
            | Self::Probe { at_ms, .. }
            | Self::UnsolicitedReply { at_ms, .. }
            | Self::EthernetSenderMismatch { at_ms, .. }
            | Self::InvalidSenderMac { at_ms, .. }
            | Self::UnknownOperation { at_ms, .. } => *at_ms,
        }
    }
}

/// Fixed-capacity output buffer for up to `M` findings.
///
/// When full, further findings are counted in [`dropped`](Self::dropped);
/// nothing is discarded silently. Call [`clear`](Self::clear) after
/// consuming the contents.
#[derive(Debug, Clone)]
pub struct Findings<const M: usize> {
    items: [Option<Finding>; M],
    len: usize,
    dropped: u32,
}

impl<const M: usize> Findings<M> {
    /// Creates an empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; M],
            len: 0,
            dropped: 0,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len += 1;
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if nothing is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit since the last [`clear`](Self::clear).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Stored finding at `index`, in report order.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&Finding> {
        if index >= self.len {
            return None;
        }
        self.items.get(index).and_then(Option::as_ref)
    }

    /// Iterates over stored findings in report order.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().take(self.len).flatten()
    }

    /// Returns `true` if a stored finding has the given kind.
    #[must_use]
    pub fn contains_kind(&self, kind: FindingKind) -> bool {
        self.iter().any(|f| f.kind() == kind)
    }

    /// Removes all stored findings and resets the drop counter.
    pub fn clear(&mut self) {
        for slot in &mut self.items {
            *slot = None;
        }
        self.len = 0;
        self.dropped = 0;
    }
}

impl<const M: usize> Default for Findings<M> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(t: u64) -> Finding {
        Finding::Probe {
            sender_mac: MacAddr([2, 0, 0, 0, 0, 1]),
            target_ip: Ipv4Addr::new(192, 0, 2, 1),
            at_ms: t,
        }
    }

    #[test]
    fn buffer_bounds_and_drops() {
        let mut out: Findings<1> = Findings::new();
        out.push(probe(1));
        out.push(probe(2));
        assert_eq!(out.len(), 1);
        assert_eq!(out.dropped(), 1);
        assert_eq!(out.get(0).map(Finding::at_ms), Some(1));
        assert!(out.get(1).is_none());
        assert!(out.contains_kind(FindingKind::Probe));
        assert!(!out.contains_kind(FindingKind::GratuitousArp));
        out.clear();
        assert!(out.is_empty());
        assert_eq!(out.dropped(), 0);
    }
}
