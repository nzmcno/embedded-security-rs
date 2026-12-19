//! Counters and per-flow records.

use crate::key::{ip_protocol, Direction, FlowKey, IpPair, TcpFlags};

/// Saturating packet and byte counter.
///
/// Counters never wrap: once `u64::MAX` is reached they stay there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Counter {
    /// Number of packets.
    pub packets: u64,
    /// Sum of the lengths supplied with each packet.
    pub bytes: u64,
}

impl Counter {
    /// A counter with zero packets and zero bytes.
    pub const ZERO: Self = Self {
        packets: 0,
        bytes: 0,
    };

    /// Accounts one packet of `length` bytes (saturating).
    pub fn add_packet(&mut self, length: u32) {
        self.packets = self.packets.saturating_add(1);
        self.bytes = self.bytes.saturating_add(u64::from(length));
    }

    /// Adds `other` into `self` (saturating).
    pub fn merge(&mut self, other: Counter) {
        self.packets = self.packets.saturating_add(other.packets);
        self.bytes = self.bytes.saturating_add(other.bytes);
    }

    /// Returns the saturating sum of two counters.
    #[must_use]
    pub const fn saturating_sum(self, other: Counter) -> Counter {
        Counter {
            packets: self.packets.saturating_add(other.packets),
            bytes: self.bytes.saturating_add(other.bytes),
        }
    }
}

/// Number of packets carrying selected TCP flags (saturating).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TcpFlagCounters {
    /// Packets with SYN set (including SYN+ACK).
    pub syn: u32,
    /// Packets with FIN set.
    pub fin: u32,
    /// Packets with RST set.
    pub rst: u32,
}

impl TcpFlagCounters {
    fn add(&mut self, flags: TcpFlags) {
        if flags.contains(TcpFlags::SYN) {
            self.syn = self.syn.saturating_add(1);
        }
        if flags.contains(TcpFlags::FIN) {
            self.fin = self.fin.saturating_add(1);
        }
        if flags.contains(TcpFlags::RST) {
            self.rst = self.rst.saturating_add(1);
        }
    }
}

/// Summary of one bidirectional flow.
///
/// The record keeps the orientation of the first packet seen: that packet's
/// source is the "originator" and its packets count as
/// [`Direction::Forward`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowRecord {
    key: FlowKey,
    forward: Counter,
    reverse: Counter,
    first_seen_ms: u64,
    last_seen_ms: u64,
    tcp_flags: TcpFlagCounters,
}

impl FlowRecord {
    /// Creates an empty record whose forward orientation is `key`.
    pub(crate) const fn new(key: FlowKey, now_ms: u64) -> Self {
        Self {
            key,
            forward: Counter::ZERO,
            reverse: Counter::ZERO,
            first_seen_ms: now_ms,
            last_seen_ms: now_ms,
            tcp_flags: TcpFlagCounters {
                syn: 0,
                fin: 0,
                rst: 0,
            },
        }
    }

    /// Accounts one packet. TCP flags are only counted for TCP flows.
    pub(crate) fn update(
        &mut self,
        direction: Direction,
        length: u32,
        tcp_flags: Option<TcpFlags>,
        now_ms: u64,
    ) {
        match direction {
            Direction::Forward => self.forward.add_packet(length),
            Direction::Reverse => self.reverse.add_packet(length),
        }
        if self.key.protocol() == ip_protocol::TCP {
            if let Some(flags) = tcp_flags {
                self.tcp_flags.add(flags);
            }
        }
        // Out-of-order timestamps are folded, never rejected.
        if now_ms < self.first_seen_ms {
            self.first_seen_ms = now_ms;
        }
        if now_ms > self.last_seen_ms {
            self.last_seen_ms = now_ms;
        }
    }

    /// Returns `true` if the flow has been silent for at least `timeout_ms`.
    /// A timeout of `0` disables expiry.
    pub(crate) const fn is_idle(&self, now_ms: u64, timeout_ms: u64) -> bool {
        timeout_ms != 0 && now_ms.saturating_sub(self.last_seen_ms) >= timeout_ms
    }

    /// Key in the originator's orientation.
    #[must_use]
    pub const fn key(&self) -> FlowKey {
        self.key
    }

    /// Address pair in the originator's orientation.
    #[must_use]
    pub const fn ip(&self) -> IpPair {
        self.key.ip()
    }

    /// Originator → responder traffic.
    #[must_use]
    pub const fn forward(&self) -> Counter {
        self.forward
    }

    /// Responder → originator traffic.
    #[must_use]
    pub const fn reverse(&self) -> Counter {
        self.reverse
    }

    /// Traffic of the given direction.
    #[must_use]
    pub const fn counter(&self, direction: Direction) -> Counter {
        match direction {
            Direction::Forward => self.forward,
            Direction::Reverse => self.reverse,
        }
    }

    /// Both directions combined (saturating).
    #[must_use]
    pub const fn total(&self) -> Counter {
        self.forward.saturating_sum(self.reverse)
    }

    /// Smallest timestamp supplied for this flow.
    #[must_use]
    pub const fn first_seen_ms(&self) -> u64 {
        self.first_seen_ms
    }

    /// Largest timestamp supplied for this flow.
    #[must_use]
    pub const fn last_seen_ms(&self) -> u64 {
        self.last_seen_ms
    }

    /// `last_seen_ms - first_seen_ms`.
    #[must_use]
    pub const fn duration_ms(&self) -> u64 {
        self.last_seen_ms.saturating_sub(self.first_seen_ms)
    }

    /// SYN/FIN/RST counters (always zero for non-TCP flows).
    #[must_use]
    pub const fn tcp_flags(&self) -> TcpFlagCounters {
        self.tcp_flags
    }

    /// Returns `true` if the reverse direction has carried at least one packet.
    #[must_use]
    pub const fn is_bidirectional(&self) -> bool {
        self.reverse.packets != 0
    }
}

/// Packet and byte totals per IP version and per common IP protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ProtocolCounters {
    /// IPv4 packets.
    pub ipv4: Counter,
    /// IPv6 packets.
    pub ipv6: Counter,
    /// TCP (protocol 6).
    pub tcp: Counter,
    /// UDP (protocol 17).
    pub udp: Counter,
    /// ICMP (protocol 1).
    pub icmpv4: Counter,
    /// ICMPv6 (protocol 58).
    pub icmpv6: Counter,
    /// Every other IP protocol number.
    pub other: Counter,
}

impl ProtocolCounters {
    pub(crate) fn add(&mut self, key: &FlowKey, length: u32) {
        if key.ip().is_ipv4() {
            self.ipv4.add_packet(length);
        } else {
            self.ipv6.add_packet(length);
        }
        let bucket = match key.protocol() {
            ip_protocol::TCP => &mut self.tcp,
            ip_protocol::UDP => &mut self.udp,
            ip_protocol::ICMP => &mut self.icmpv4,
            ip_protocol::ICMPV6 => &mut self.icmpv6,
            _ => &mut self.other,
        };
        bucket.add_packet(length);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::Ipv4Addr;

    fn tcp_key() -> FlowKey {
        FlowKey::ipv4(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 2),
            50_000,
            443,
            ip_protocol::TCP,
        )
    }

    #[test]
    fn counter_saturates() {
        let mut c = Counter {
            packets: u64::MAX,
            bytes: u64::MAX - 1,
        };
        c.add_packet(10);
        assert_eq!(c.packets, u64::MAX);
        assert_eq!(c.bytes, u64::MAX);
        c.merge(Counter {
            packets: 5,
            bytes: 5,
        });
        assert_eq!(c, Counter {
            packets: u64::MAX,
            bytes: u64::MAX
        });
    }

    #[test]
    fn update_splits_directions_and_folds_timestamps() {
        let mut r = FlowRecord::new(tcp_key(), 1_000);
        r.update(Direction::Forward, 60, Some(TcpFlags::SYN), 1_000);
        r.update(Direction::Reverse, 60, Some(TcpFlags::SYN | TcpFlags::ACK), 1_010);
        r.update(Direction::Forward, 1_500, Some(TcpFlags::ACK), 900); // late timestamp
        assert_eq!(r.forward(), Counter { packets: 2, bytes: 1_560 });
        assert_eq!(r.reverse(), Counter { packets: 1, bytes: 60 });
        assert_eq!(r.total(), Counter { packets: 3, bytes: 1_620 });
        assert_eq!(r.first_seen_ms(), 900);
        assert_eq!(r.last_seen_ms(), 1_010);
        assert_eq!(r.duration_ms(), 110);
        assert_eq!(r.tcp_flags().syn, 2);
        assert_eq!(r.tcp_flags().fin, 0);
        assert!(r.is_bidirectional());
    }

    #[test]
    fn tcp_flags_ignored_for_udp() {
        let key = FlowKey::ipv4(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 2),
            5353,
            5353,
            ip_protocol::UDP,
        );
        let mut r = FlowRecord::new(key, 0);
        r.update(Direction::Forward, 10, Some(TcpFlags::RST), 0);
        assert_eq!(r.tcp_flags(), TcpFlagCounters::default());
    }

    #[test]
    fn idle_boundaries() {
        let r = FlowRecord::new(tcp_key(), 100);
        assert!(!r.is_idle(100, 0), "timeout 0 disables expiry");
        assert!(!r.is_idle(u64::MAX, 0));
        assert!(!r.is_idle(149, 50));
        assert!(r.is_idle(150, 50));
        assert!(!r.is_idle(50, 50), "clock going backwards is not idle");
    }

    #[test]
    fn protocol_counters_bucket_by_number() {
        let mut p = ProtocolCounters::default();
        p.add(&tcp_key(), 40);
        let other = FlowKey::ipv4(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 2),
            0,
            0,
            50, // ESP
        );
        p.add(&other, 100);
        assert_eq!(p.ipv4, Counter { packets: 2, bytes: 140 });
        assert_eq!(p.tcp, Counter { packets: 1, bytes: 40 });
        assert_eq!(p.other, Counter { packets: 1, bytes: 100 });
        assert_eq!(p.ipv6, Counter::ZERO);
    }
}
