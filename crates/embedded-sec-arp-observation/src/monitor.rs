//! Passive, bounded IPv4-to-MAC binding monitor.

use core::net::Ipv4Addr;
use core::num::NonZeroU16;

use crate::finding::{Finding, Findings};
use crate::mac::MacAddr;
use crate::packet::{ArpPacket, EthernetArp, Operation};

/// An observed IPv4-to-MAC binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Binding {
    /// IPv4 address.
    pub ip: Ipv4Addr,
    /// MAC currently bound to `ip`.
    pub mac: MacAddr,
    /// When this IP-to-MAC pair was first seen.
    pub first_seen_ms: u64,
    /// When this IP-to-MAC pair was last seen.
    pub last_seen_ms: u64,
    /// Number of inconsistent MAC changes observed for this IP (saturating).
    pub changes: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PendingRequest {
    requester_ip: Ipv4Addr,
    requested_ip: Ipv4Addr,
    at_ms: u64,
}

/// Configuration of an [`ArpMonitor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ArpMonitorConfig {
    /// Report [`Finding::MacClaimsManyIps`] when one MAC holds at least this
    /// many non-stale bindings. `None` disables the check.
    pub many_ips_threshold: Option<NonZeroU16>,
    /// A binding not seen for at least this long is stale: a different MAC
    /// may replace it without an [`Finding::InconsistentMapping`]. `0` means
    /// bindings never become stale.
    pub binding_ttl_ms: u64,
    /// Remember requests to report [`Finding::UnsolicitedReply`].
    pub track_requests: bool,
    /// A reply matches a request seen at most this long before it.
    pub request_window_ms: u64,
}

impl ArpMonitorConfig {
    /// Default configuration: threshold 8 IPs per MAC, bindings never stale,
    /// request tracking off, 2 s request window.
    pub const DEFAULT: Self = Self {
        many_ips_threshold: NonZeroU16::new(8),
        binding_ttl_ms: 0,
        track_requests: false,
        request_window_ms: 2_000,
    };
}

impl Default for ArpMonitorConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Monitor counters (saturating).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ArpStats {
    /// Packets observed.
    pub packets: u64,
    /// New bindings stored.
    pub bindings_learned: u64,
    /// Bindings evicted because the table was full (least recently seen first).
    pub binding_evictions: u32,
    /// Stale bindings replaced by a different MAC without a finding.
    pub stale_replacements: u32,
    /// Pending requests evicted because the request table was full; may
    /// cause spurious [`Finding::UnsolicitedReply`] findings.
    pub pending_evictions: u32,
}

/// Passive ARP monitor with up to `N` bindings and `R` pending requests.
///
/// Feed every observed ARP packet; findings are appended to a caller-owned
/// [`Findings`] buffer. The monitor never generates traffic.
///
/// RAM ≈ `40 × N + 24 × R + ~64` bytes (estimate, not measured). Each
/// observation is O(N + R).
#[derive(Debug, Clone)]
pub struct ArpMonitor<const N: usize, const R: usize> {
    config: ArpMonitorConfig,
    bindings: [Option<Binding>; N],
    pending: [Option<PendingRequest>; R],
    stats: ArpStats,
}

impl<const N: usize, const R: usize> ArpMonitor<N, R> {
    /// Creates an empty monitor.
    #[must_use]
    pub const fn new(config: ArpMonitorConfig) -> Self {
        Self {
            config,
            bindings: [None; N],
            pending: [None; R],
            stats: ArpStats {
                packets: 0,
                bindings_learned: 0,
                binding_evictions: 0,
                stale_replacements: 0,
                pending_evictions: 0,
            },
        }
    }

    /// Observes an ARP packet without Ethernet header information.
    pub fn observe_packet<const M: usize>(
        &mut self,
        packet: &ArpPacket,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        self.observe(packet, None, now_ms, out);
    }

    /// Observes an ARP packet with its Ethernet header; additionally checks
    /// that the Ethernet source equals the ARP sender hardware address.
    pub fn observe_frame<const M: usize>(
        &mut self,
        frame: &EthernetArp,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        self.observe(&frame.packet, Some(frame.eth_src), now_ms, out);
    }

    /// Current binding for `ip`, if any.
    #[must_use]
    pub fn binding(&self, ip: Ipv4Addr) -> Option<&Binding> {
        self.bindings.iter().flatten().find(|b| b.ip == ip)
    }

    /// Iterates over all bindings in slot order.
    pub fn bindings(&self) -> impl Iterator<Item = &Binding> + '_ {
        self.bindings.iter().flatten()
    }

    /// Configuration in use.
    #[must_use]
    pub const fn config(&self) -> &ArpMonitorConfig {
        &self.config
    }

    /// Counters.
    #[must_use]
    pub const fn stats(&self) -> ArpStats {
        self.stats
    }

    fn observe<const M: usize>(
        &mut self,
        packet: &ArpPacket,
        eth_src: Option<MacAddr>,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        self.stats.packets = self.stats.packets.saturating_add(1);

        if let Some(ethernet_src) = eth_src {
            if ethernet_src != packet.sender_mac {
                out.push(Finding::EthernetSenderMismatch {
                    ethernet_src,
                    arp_sender: packet.sender_mac,
                    sender_ip: packet.sender_ip,
                    at_ms: now_ms,
                });
            }
        }

        if let Operation::Unknown(code) = packet.operation {
            out.push(Finding::UnknownOperation {
                code,
                sender_mac: packet.sender_mac,
                at_ms: now_ms,
            });
            return;
        }

        if !packet.sender_mac.is_valid_sender() {
            out.push(Finding::InvalidSenderMac {
                sender_mac: packet.sender_mac,
                sender_ip: packet.sender_ip,
                at_ms: now_ms,
            });
            return;
        }

        if packet.is_probe() {
            out.push(Finding::Probe {
                sender_mac: packet.sender_mac,
                target_ip: packet.target_ip,
                at_ms: now_ms,
            });
            return;
        }

        let gratuitous = packet.is_gratuitous();
        if gratuitous {
            out.push(Finding::GratuitousArp {
                ip: packet.sender_ip,
                mac: packet.sender_mac,
                operation: packet.operation,
                at_ms: now_ms,
            });
        }

        if self.config.track_requests && !gratuitous {
            match packet.operation {
                Operation::Request => self.remember_request(packet, now_ms),
                Operation::Reply => {
                    if !self.has_matching_request(packet, now_ms) {
                        out.push(Finding::UnsolicitedReply {
                            sender_ip: packet.sender_ip,
                            sender_mac: packet.sender_mac,
                            target_ip: packet.target_ip,
                            target_mac: packet.target_mac,
                            at_ms: now_ms,
                        });
                    }
                }
                Operation::Unknown(_) => {}
            }
        }

        self.learn(packet.sender_ip, packet.sender_mac, now_ms, out);
    }

    fn is_stale(&self, binding: &Binding, now_ms: u64) -> bool {
        let ttl = self.config.binding_ttl_ms;
        ttl != 0 && now_ms.saturating_sub(binding.last_seen_ms) >= ttl
    }

    /// RFC 826 "merge" semantics on the observer side: record the sender's
    /// IP-to-MAC pair and report inconsistencies.
    fn learn<const M: usize>(
        &mut self,
        ip: Ipv4Addr,
        mac: MacAddr,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        if let Some(index) = self.bindings.iter().position(|slot| {
            slot.as_ref().is_some_and(|b| b.ip == ip)
        }) {
            let Some(existing) = self.bindings.get(index).copied().flatten() else {
                return;
            };
            if existing.mac == mac {
                if let Some(Some(b)) = self.bindings.get_mut(index) {
                    if now_ms > b.last_seen_ms {
                        b.last_seen_ms = now_ms;
                    }
                }
                return;
            }
            let stale = self.is_stale(&existing, now_ms);
            let replacement = Binding {
                ip,
                mac,
                first_seen_ms: now_ms,
                last_seen_ms: now_ms,
                changes: if stale {
                    existing.changes
                } else {
                    existing.changes.saturating_add(1)
                },
            };
            if let Some(slot) = self.bindings.get_mut(index) {
                *slot = Some(replacement);
            }
            if stale {
                self.stats.stale_replacements = self.stats.stale_replacements.saturating_add(1);
            } else {
                out.push(Finding::InconsistentMapping {
                    ip,
                    previous_mac: existing.mac,
                    observed_mac: mac,
                    previous_first_seen_ms: existing.first_seen_ms,
                    previous_last_seen_ms: existing.last_seen_ms,
                    at_ms: now_ms,
                });
            }
            self.check_many_ips(mac, ip, now_ms, out);
            return;
        }

        let binding = Binding {
            ip,
            mac,
            first_seen_ms: now_ms,
            last_seen_ms: now_ms,
            changes: 0,
        };
        let index = match self.bindings.iter().position(Option::is_none) {
            Some(free) => Some(free),
            None => {
                let victim = self.least_recent_binding();
                if victim.is_some() {
                    self.stats.binding_evictions = self.stats.binding_evictions.saturating_add(1);
                }
                victim
            }
        };
        let Some(index) = index else {
            return; // N == 0: nothing can be stored
        };
        if let Some(slot) = self.bindings.get_mut(index) {
            *slot = Some(binding);
            self.stats.bindings_learned = self.stats.bindings_learned.saturating_add(1);
            self.check_many_ips(mac, ip, now_ms, out);
        }
    }

    fn least_recent_binding(&self) -> Option<usize> {
        let mut best: Option<(usize, u64)> = None;
        for (index, slot) in self.bindings.iter().enumerate() {
            let Some(b) = slot else { continue };
            match best {
                Some((_, oldest)) if oldest <= b.last_seen_ms => {}
                _ => best = Some((index, b.last_seen_ms)),
            }
        }
        best.map(|(index, _)| index)
    }

    fn check_many_ips<const M: usize>(
        &self,
        mac: MacAddr,
        latest_ip: Ipv4Addr,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        let Some(threshold) = self.config.many_ips_threshold else {
            return;
        };
        let count = self
            .bindings
            .iter()
            .flatten()
            .filter(|b| b.mac == mac && !self.is_stale(b, now_ms))
            .count();
        let ip_count = u16::try_from(count).unwrap_or(u16::MAX);
        if ip_count >= threshold.get() {
            out.push(Finding::MacClaimsManyIps {
                mac,
                ip_count,
                threshold: threshold.get(),
                latest_ip,
                at_ms: now_ms,
            });
        }
    }

    fn request_expired(&self, request: &PendingRequest, now_ms: u64) -> bool {
        now_ms.saturating_sub(request.at_ms) > self.config.request_window_ms
    }

    fn remember_request(&mut self, packet: &ArpPacket, now_ms: u64) {
        let entry = PendingRequest {
            requester_ip: packet.sender_ip,
            requested_ip: packet.target_ip,
            at_ms: now_ms,
        };
        // Refresh an identical pending request.
        if let Some(existing) = self.pending.iter_mut().flatten().find(|p| {
            p.requester_ip == entry.requester_ip && p.requested_ip == entry.requested_ip
        }) {
            existing.at_ms = now_ms;
            return;
        }
        // Free or expired slot first; otherwise evict the oldest.
        let mut target: Option<usize> = None;
        let mut oldest: Option<(usize, u64)> = None;
        for (index, slot) in self.pending.iter().enumerate() {
            match slot {
                None => {
                    target = Some(index);
                    break;
                }
                Some(p) if self.request_expired(p, now_ms) => {
                    target = Some(index);
                    break;
                }
                Some(p) => match oldest {
                    Some((_, t)) if t <= p.at_ms => {}
                    _ => oldest = Some((index, p.at_ms)),
                },
            }
        }
        if target.is_none() {
            target = oldest.map(|(index, _)| index);
            if target.is_some() {
                self.stats.pending_evictions = self.stats.pending_evictions.saturating_add(1);
            }
        }
        if let Some(index) = target {
            if let Some(slot) = self.pending.get_mut(index) {
                *slot = Some(entry);
            }
        }
    }

    /// A reply from `sender_ip` to `target_ip` answers a request from
    /// `target_ip` asking for `sender_ip`. Matching requests are kept until
    /// they expire, so retransmitted replies are not flagged.
    fn has_matching_request(&self, reply: &ArpPacket, now_ms: u64) -> bool {
        self.pending.iter().flatten().any(|p| {
            p.requested_ip == reply.sender_ip
                && p.requester_ip == reply.target_ip
                && !self.request_expired(p, now_ms)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const M1: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
    const IP1: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const IP2: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

    fn request(sender_mac: MacAddr, sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> ArpPacket {
        ArpPacket {
            operation: Operation::Request,
            sender_mac,
            sender_ip,
            target_mac: MacAddr::ZERO,
            target_ip,
        }
    }

    #[test]
    fn zero_capacity_monitor_learns_nothing_and_never_panics() {
        let mut m: ArpMonitor<0, 0> = ArpMonitor::new(ArpMonitorConfig {
            track_requests: true,
            ..ArpMonitorConfig::DEFAULT
        });
        let mut out: Findings<4> = Findings::new();
        m.observe_packet(&request(M1, IP1, IP2), 0, &mut out);
        assert_eq!(m.bindings().count(), 0);
        assert_eq!(m.stats().bindings_learned, 0);
        assert_eq!(m.stats().packets, 1);
    }

    #[test]
    fn pending_request_refresh_and_expiry() {
        let mut m: ArpMonitor<4, 1> = ArpMonitor::new(ArpMonitorConfig {
            track_requests: true,
            request_window_ms: 100,
            ..ArpMonitorConfig::DEFAULT
        });
        let req = request(M1, IP1, IP2);
        m.remember_request(&req, 0);
        m.remember_request(&req, 50); // refresh, no eviction
        assert_eq!(m.stats().pending_evictions, 0);
        let reply = ArpPacket {
            operation: Operation::Reply,
            sender_mac: MacAddr([0x02, 0, 0, 0, 0, 0x02]),
            sender_ip: IP2,
            target_mac: M1,
            target_ip: IP1,
        };
        assert!(m.has_matching_request(&reply, 150));
        assert!(!m.has_matching_request(&reply, 151));
        // Expired slot is reused without counting an eviction.
        m.remember_request(&request(M1, IP1, Ipv4Addr::new(192, 0, 2, 3)), 500);
        assert_eq!(m.stats().pending_evictions, 0);
        // Full with a live entry: eviction is counted.
        m.remember_request(&request(M1, IP1, Ipv4Addr::new(192, 0, 2, 4)), 510);
        assert_eq!(m.stats().pending_evictions, 1);
    }
}
