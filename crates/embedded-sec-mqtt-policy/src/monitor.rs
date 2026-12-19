//! Stateful per-connection monitor with bounded counters.

use crate::{
    assess_frame, parse_packet, validate_frame, ConnectionContext, Error, FindingKind, Findings,
    Frame, MqttPolicy, Packet, PacketType, ParseOptions,
};

/// Saturating per-connection counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct Counters {
    /// Packets passed to [`SessionMonitor::observe`].
    pub packets: u32,
    /// Packets that failed to decode.
    pub malformed: u32,
    /// Protocol violations detected.
    pub violations: u32,
    /// Policy findings produced.
    pub policy_findings: u32,
    /// CONNECT packets.
    pub connects: u32,
    /// PUBLISH packets with QoS 0.
    pub publish_qos0: u32,
    /// PUBLISH packets with QoS 1.
    pub publish_qos1: u32,
    /// PUBLISH packets with QoS 2.
    pub publish_qos2: u32,
    /// PUBLISH packets with the invalid QoS value 3.
    pub publish_invalid_qos: u32,
    /// PUBLISH packets with RETAIN set.
    pub retained_publishes: u32,
    /// PUBREC packets.
    pub pubrec: u32,
    /// PUBREL packets.
    pub pubrel: u32,
    /// PUBCOMP packets.
    pub pubcomp: u32,
    /// Topic filters in SUBSCRIBE packets.
    pub subscription_filters: u32,
}

impl Counters {
    /// QoS 2 publishes not yet matched by a PUBCOMP (approximation: counts
    /// only, no packet identifier tracking).
    #[must_use]
    pub const fn qos2_outstanding(&self) -> u32 {
        self.publish_qos2.saturating_sub(self.pubcomp)
    }
}

/// Observes the packets of one connection (one direction or both), keeping
/// the negotiated protocol version, bounded counters and a QoS 2 rate window.
///
/// Time is supplied by the caller (`now_ms`, any monotonic origin); the
/// monitor never reads a clock. If time goes backwards the current window
/// simply continues. RAM: about 80 bytes (estimate).
#[derive(Debug, Clone)]
pub struct SessionMonitor {
    ctx: ConnectionContext,
    counters: Counters,
    window_start_ms: Option<u64>,
    qos2_in_window: u32,
    storm_reported: bool,
}

impl SessionMonitor {
    /// New monitor. `ctx.version` is used until a CONNECT is observed.
    #[must_use]
    pub const fn new(ctx: ConnectionContext) -> Self {
        Self {
            ctx,
            counters: Counters {
                packets: 0,
                malformed: 0,
                violations: 0,
                policy_findings: 0,
                connects: 0,
                publish_qos0: 0,
                publish_qos1: 0,
                publish_qos2: 0,
                publish_invalid_qos: 0,
                retained_publishes: 0,
                pubrec: 0,
                pubrel: 0,
                pubcomp: 0,
                subscription_filters: 0,
            },
            window_start_ms: None,
            qos2_in_window: 0,
            storm_reported: false,
        }
    }

    /// Current context (the version follows the last CONNECT observed).
    #[must_use]
    pub const fn context(&self) -> ConnectionContext {
        self.ctx
    }

    /// Counters so far.
    #[must_use]
    pub const fn counters(&self) -> Counters {
        self.counters
    }

    /// Decodes, validates and assesses one packet.
    ///
    /// Decode failures are recorded as [`FindingKind::MalformedPacket`] and
    /// returned as `Err`.
    ///
    /// # Errors
    ///
    /// The decode [`Error`], if the packet cannot be decoded.
    pub fn observe<'a, const N: usize>(
        &mut self,
        input: &'a [u8],
        now_ms: u64,
        policy: &MqttPolicy<'_>,
        options: &ParseOptions,
        findings: &mut Findings<N>,
    ) -> Result<Frame<'a>, Error> {
        let c = &mut self.counters;
        c.packets = c.packets.saturating_add(1);
        let frame = match parse_packet(input, self.ctx.version, options) {
            Ok(frame) => frame,
            Err(e) => {
                c.malformed = c.malformed.saturating_add(1);
                findings.record(FindingKind::MalformedPacket(e));
                return Err(e);
            }
        };
        if let Packet::Connect(connect) = &frame.packet {
            self.ctx.version = connect.version;
            self.counters.connects = self.counters.connects.saturating_add(1);
        }

        let violations = validate_frame(&frame, self.ctx.version, findings);
        let policy_findings = assess_frame(&frame, &self.ctx, policy, findings);
        self.counters.violations = self.counters.violations.saturating_add(violations);
        self.counters.policy_findings = self.counters.policy_findings.saturating_add(policy_findings);

        match &frame.packet {
            Packet::Publish(publish) => {
                let c = &mut self.counters;
                match publish.qos_bits() {
                    0 => c.publish_qos0 = c.publish_qos0.saturating_add(1),
                    1 => c.publish_qos1 = c.publish_qos1.saturating_add(1),
                    2 => c.publish_qos2 = c.publish_qos2.saturating_add(1),
                    _ => c.publish_invalid_qos = c.publish_invalid_qos.saturating_add(1),
                }
                if publish.retain() {
                    c.retained_publishes = c.retained_publishes.saturating_add(1);
                }
                if publish.qos_bits() == 2 {
                    self.track_qos2(now_ms, policy, findings);
                }
            }
            Packet::Subscribe(s) => {
                self.counters.subscription_filters = self
                    .counters
                    .subscription_filters
                    .saturating_add(u32::from(s.filter_count));
            }
            Packet::Other(o) => {
                let c = &mut self.counters;
                match o.packet_type {
                    PacketType::Pubrec => c.pubrec = c.pubrec.saturating_add(1),
                    PacketType::Pubrel => c.pubrel = c.pubrel.saturating_add(1),
                    PacketType::Pubcomp => c.pubcomp = c.pubcomp.saturating_add(1),
                    _ => {}
                }
            }
            Packet::Connect(_) | Packet::Connack(_) | Packet::Unsubscribe(_) => {}
        }
        Ok(frame)
    }

    fn track_qos2<const N: usize>(
        &mut self,
        now_ms: u64,
        policy: &MqttPolicy<'_>,
        findings: &mut Findings<N>,
    ) {
        if policy.qos2_storm_threshold == 0 || policy.qos2_window_ms == 0 {
            return;
        }
        let start = *self.window_start_ms.get_or_insert(now_ms);
        if now_ms.saturating_sub(start) >= policy.qos2_window_ms {
            self.window_start_ms = Some(now_ms);
            self.qos2_in_window = 0;
            self.storm_reported = false;
        }
        self.qos2_in_window = self.qos2_in_window.saturating_add(1);
        if self.qos2_in_window > policy.qos2_storm_threshold && !self.storm_reported {
            self.storm_reported = true;
            findings.record(FindingKind::Qos2Storm {
                publishes_in_window: self.qos2_in_window,
            });
            self.counters.policy_findings = self.counters.policy_findings.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ProtocolVersion, Transport};

    // PUBLISH QoS 2, topic "q", packet id 1, empty payload.
    // 0x34 = PUBLISH | QoS 2 (flags 0100). Remaining length: 3 + 2 = 5.
    const PUB_QOS2: [u8; 7] = [0x34, 0x05, 0x00, 0x01, b'q', 0x00, 0x01];

    #[test]
    fn qos2_storm_reported_once_per_window() {
        let mut policy = MqttPolicy::new();
        policy.qos2_storm_threshold = 3;
        policy.qos2_window_ms = 1_000;
        let ctx = ConnectionContext::new(Transport::Tls, ProtocolVersion::V3_1_1);
        let mut m = SessionMonitor::new(ctx);
        let mut f: Findings<8> = Findings::new();
        for i in 0..10u64 {
            m.observe(&PUB_QOS2, 100 + i, &policy, &ParseOptions::new(), &mut f).unwrap();
        }
        let storms = f
            .iter()
            .filter(|x| matches!(x.kind, FindingKind::Qos2Storm { .. }))
            .count();
        assert_eq!(storms, 1);
        assert!(f.contains(FindingKind::Qos2Storm { publishes_in_window: 4 }));
        assert_eq!(m.counters().publish_qos2, 10);
        assert_eq!(m.counters().qos2_outstanding(), 10);

        // New window: counting restarts and a new storm can be reported.
        for i in 0..4u64 {
            m.observe(&PUB_QOS2, 2_000 + i, &policy, &ParseOptions::new(), &mut f).unwrap();
        }
        let storms = f
            .iter()
            .filter(|x| matches!(x.kind, FindingKind::Qos2Storm { .. }))
            .count();
        assert_eq!(storms, 2);
    }

    #[test]
    fn time_going_backwards_does_not_panic() {
        let policy = MqttPolicy::new();
        let ctx = ConnectionContext::new(Transport::Tls, ProtocolVersion::V3_1_1);
        let mut m = SessionMonitor::new(ctx);
        let mut f: Findings<4> = Findings::new();
        m.observe(&PUB_QOS2, u64::MAX, &policy, &ParseOptions::new(), &mut f).unwrap();
        m.observe(&PUB_QOS2, 0, &policy, &ParseOptions::new(), &mut f).unwrap();
        assert_eq!(m.counters().publish_qos2, 2);
    }

    #[test]
    fn malformed_is_counted_and_recorded() {
        let ctx = ConnectionContext::new(Transport::Unknown, ProtocolVersion::V3_1_1);
        let mut m = SessionMonitor::new(ctx);
        let mut f: Findings<4> = Findings::new();
        let r = m.observe(&[0x30, 0x05, 0x00], 0, &MqttPolicy::new(), &ParseOptions::new(), &mut f);
        assert_eq!(r, Err(Error::Truncated));
        assert_eq!(m.counters().malformed, 1);
        assert!(f.contains(FindingKind::MalformedPacket(Error::Truncated)));
    }

    #[test]
    fn pubcomp_reduces_outstanding() {
        let ctx = ConnectionContext::new(Transport::Tls, ProtocolVersion::V3_1_1);
        let mut m = SessionMonitor::new(ctx);
        let mut f: Findings<4> = Findings::new();
        let p = MqttPolicy::new();
        let o = ParseOptions::new();
        m.observe(&PUB_QOS2, 0, &p, &o, &mut f).unwrap();
        m.observe(&[0x50, 0x02, 0x00, 0x01], 1, &p, &o, &mut f).unwrap(); // PUBREC
        m.observe(&[0x62, 0x02, 0x00, 0x01], 2, &p, &o, &mut f).unwrap(); // PUBREL (flags 0010)
        m.observe(&[0x70, 0x02, 0x00, 0x01], 3, &p, &o, &mut f).unwrap(); // PUBCOMP
        let c = m.counters();
        assert_eq!((c.pubrec, c.pubrel, c.pubcomp), (1, 1, 1));
        assert_eq!(c.qos2_outstanding(), 0);
        assert_eq!(c.violations, 0);
        assert!(f.is_empty());
    }
}
