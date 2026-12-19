//! Protocol rule validation of decoded packets.
//!
//! Each check cites the MQTT 3.1.1 / MQTT 5.0 section it paraphrases.

use crate::packet::{ConnackInfo, ConnectInfo, PublishInfo, SubscribeInfo, UnsubscribeInfo};
use crate::topic::{validate_topic_filter, validate_topic_name};
use crate::{
    ConnackStatus, FindingKind, Findings, Frame, Packet, PacketType, ProtocolName,
    ProtocolVersion, TopicError, Violation,
};

/// Collects violations and counts them (including ones dropped by a full buffer).
struct Sink<'f, const N: usize> {
    findings: &'f mut Findings<N>,
    count: u32,
}

impl<const N: usize> Sink<'_, N> {
    fn violation(&mut self, violation: Violation) {
        self.findings
            .record(FindingKind::ProtocolViolation(violation));
        self.count = self.count.saturating_add(1);
    }
}

/// Checks a decoded frame against the normative rules that can be verified
/// from one packet and records each broken rule as
/// [`FindingKind::ProtocolViolation`].
///
/// `version` is the connection's protocol version; for CONNECT the version in
/// the packet is used instead. Returns the number of violations detected
/// (including any that did not fit into `findings`).
pub fn validate_frame<const N: usize>(
    frame: &Frame<'_>,
    version: ProtocolVersion,
    findings: &mut Findings<N>,
) -> u32 {
    let mut sink = Sink { findings, count: 0 };
    let version = match &frame.packet {
        Packet::Connect(c) => c.version,
        _ => version,
    };
    check_header(frame, version, &mut sink);
    match &frame.packet {
        Packet::Connect(c) => check_connect(c, &mut sink),
        Packet::Connack(c) => check_connack(c, &mut sink),
        Packet::Publish(p) => check_publish(p, version, &mut sink),
        Packet::Subscribe(s) => check_subscribe(s, version, &mut sink),
        Packet::Unsubscribe(u) => check_unsubscribe(u, &mut sink),
        Packet::Other(o) => {
            // §2.3.1 (both versions): packet identifiers are non-zero.
            if o.packet_id == Some(0) {
                sink.violation(Violation::ZeroPacketIdentifier);
            }
        }
    }
    sink.count
}

fn check_header<const N: usize>(frame: &Frame<'_>, version: ProtocolVersion, sink: &mut Sink<'_, N>) {
    let header = &frame.header;
    let v5 = version.is_v5();
    let reserved = match header.packet_type {
        PacketType::Reserved => true,
        PacketType::Auth => !v5,
        _ => false,
    };
    if reserved {
        sink.violation(Violation::ReservedPacketType(header.packet_type));
    } else if let Some(required) = header.packet_type.required_flags() {
        // 3.1.1 §2.2.2 / 5.0 §2.1.3: flags other than the listed values are malformed.
        if header.flags != required {
            sink.violation(Violation::InvalidFixedHeaderFlags {
                packet_type: header.packet_type,
                flags: header.flags,
            });
        }
    }
    // 5.0 §1.5.5: a Variable Byte Integer uses the minimum number of bytes.
    if v5 && !header.is_minimal_encoding() {
        sink.violation(Violation::NonMinimalRemainingLength);
    }
    // Fixed body sizes: (expected, exact). 3.x sizes are exact; 5.0 acknowledgements
    // may append a reason code and properties, so only a minimum applies.
    let rule = match header.packet_type {
        PacketType::Pingreq | PacketType::Pingresp => Some((0, true)),
        PacketType::Disconnect if !v5 => Some((0, true)),
        PacketType::Connack if !v5 => Some((2, true)),
        PacketType::Puback
        | PacketType::Pubrec
        | PacketType::Pubrel
        | PacketType::Pubcomp
        | PacketType::Unsuback => Some((2, !v5)),
        _ => None,
    };
    if let Some((expected, exact)) = rule {
        let actual = header.remaining_length;
        let bad = if exact { actual != expected } else { actual < expected };
        if bad {
            sink.violation(Violation::UnexpectedRemainingLength {
                packet_type: header.packet_type,
                expected,
                actual,
            });
        }
    }
}

fn check_connect<const N: usize>(c: &ConnectInfo<'_>, sink: &mut Sink<'_, N>) {
    let name_matches_level = matches!(
        (c.protocol_name, c.version),
        (ProtocolName::Mqtt, ProtocolVersion::V3_1_1 | ProtocolVersion::V5)
            | (ProtocolName::MqIsdp, ProtocolVersion::V3_1)
    );
    if !name_matches_level {
        sink.violation(Violation::ProtocolNameLevelMismatch {
            level: c.protocol_level,
        });
    }
    // 3.1.1 §3.1.2.3 / 5.0 §3.1.2.3: reserved flag must be zero.
    if c.reserved_flag() {
        sink.violation(Violation::ConnectReservedFlagSet);
    }
    // 3.1.1 §3.1.2.6–3.1.2.7 / 5.0 §3.1.2.6–3.1.2.7: will QoS and will retain
    // are 0 when the will flag is 0; will QoS 3 is invalid.
    if !c.will_flag() && (c.will_qos_bits() != 0 || c.will_retain()) {
        sink.violation(Violation::WillFieldsWithoutWillFlag);
    }
    if c.will_qos_bits() == 3 {
        sink.violation(Violation::InvalidWillQos);
    }
    match c.version {
        ProtocolVersion::V3_1_1 => {
            // §3.1.2.9: password flag requires the user name flag (relaxed in 5.0).
            if c.password_flag() && !c.username_flag() {
                sink.violation(Violation::PasswordWithoutUsername);
            }
            // §3.1.3.1: zero-length client id requires clean session 1.
            if c.client_id_len == 0 && !c.clean_session() {
                sink.violation(Violation::EmptyClientIdWithoutCleanSession);
            }
        }
        ProtocolVersion::V3_1 => {
            // MQTT 3.1 (IBM/Eurotech 2010) restricted client ids to 1..=23 characters.
            if c.client_id_len == 0 || c.client_id_len > 23 {
                sink.violation(Violation::ClientIdLengthOutOfRange {
                    len: c.client_id_len,
                });
            }
        }
        ProtocolVersion::V5 => {}
    }
    if let Some(will) = &c.will {
        if let Err(e) = validate_topic_name(will.topic) {
            sink.violation(Violation::InvalidWillTopic(e));
        }
    }
}

fn check_connack<const N: usize>(c: &ConnackInfo, sink: &mut Sink<'_, N>) {
    // 3.1.1 §3.2.2.1 / 5.0 §3.2.2.1: bits 7..1 of the acknowledge flags are reserved.
    if c.ack_flags & 0xFE != 0 {
        sink.violation(Violation::ConnackReservedFlagsSet);
    }
    if let ConnackStatus::Invalid(code) = c.status() {
        sink.violation(Violation::InvalidConnackCode(code));
    }
    // 3.1.1 §3.2.2.2 / 5.0 §3.2.2.1.1: Session Present is 0 on refusal.
    if c.session_present() && c.code != 0 {
        sink.violation(Violation::SessionPresentWithRefusal);
    }
}

fn check_publish<const N: usize>(p: &PublishInfo<'_>, version: ProtocolVersion, sink: &mut Sink<'_, N>) {
    // 3.1.1 §3.3.1.2 / 5.0 §3.3.1.2: QoS 3 is malformed.
    if p.qos_bits() == 3 {
        sink.violation(Violation::InvalidPublishQos);
    }
    // 3.1.1 §3.3.1.1 / 5.0 §3.3.1.1: DUP is 0 for QoS 0 messages.
    if p.dup() && p.qos_bits() == 0 {
        sink.violation(Violation::DupFlagWithQos0);
    }
    match validate_topic_name(p.topic) {
        Ok(()) => {}
        // 5.0 §3.3.2.1: an empty topic is legal together with a Topic Alias
        // property; properties are not decoded, so this is not reported for 5.0.
        Err(TopicError::Empty) if version.is_v5() => {}
        Err(e) => sink.violation(Violation::InvalidTopicName(e)),
    }
    if p.packet_id == Some(0) {
        sink.violation(Violation::ZeroPacketIdentifier);
    }
}

fn check_subscribe<const N: usize>(
    s: &SubscribeInfo<'_>,
    version: ProtocolVersion,
    sink: &mut Sink<'_, N>,
) {
    if s.packet_id == 0 {
        sink.violation(Violation::ZeroPacketIdentifier);
    }
    // 3.1.1 §3.8.3 / 5.0 §3.8.3: at least one topic filter.
    if s.filter_count == 0 {
        sink.violation(Violation::EmptySubscriptionList);
    }
    let v5 = version.is_v5();
    // 3.1.1 §3.8.3.1: bits 7..2 reserved. 5.0 §3.8.3.1: bits 7..6 reserved.
    let reserved_mask = if v5 { 0xC0 } else { 0xFC };
    for item in s.subscriptions() {
        let Ok(sub) = item else {
            break;
        };
        if let Err(e) = validate_topic_filter(sub.filter) {
            sink.violation(Violation::InvalidTopicFilter(e));
        }
        if sub.options & reserved_mask != 0 {
            sink.violation(Violation::SubscriptionOptionsReservedBits(sub.options));
        }
        if sub.qos_bits() == 3 {
            sink.violation(Violation::InvalidSubscriptionQos);
        }
        if v5 && sub.retain_handling() == 3 {
            sink.violation(Violation::InvalidRetainHandling);
        }
        // 5.0 §3.8.3.1: No Local must not be set on a shared subscription.
        if v5 && sub.no_local() && sub.filter.starts_with("$share/") {
            sink.violation(Violation::NoLocalOnSharedSubscription);
        }
    }
}

fn check_unsubscribe<const N: usize>(u: &UnsubscribeInfo<'_>, sink: &mut Sink<'_, N>) {
    if u.packet_id == 0 {
        sink.violation(Violation::ZeroPacketIdentifier);
    }
    // 3.1.1 §3.10.3 / 5.0 §3.10.3: at least one topic filter.
    if u.filter_count == 0 {
        sink.violation(Violation::EmptySubscriptionList);
    }
    for item in u.filters() {
        let Ok(filter) = item else {
            break;
        };
        if let Err(e) = validate_topic_filter(filter) {
            sink.violation(Violation::InvalidTopicFilter(e));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_packet, ParseOptions};

    fn violations(bytes: &[u8], version: ProtocolVersion) -> Findings<16> {
        let frame = parse_packet(bytes, version, &ParseOptions::new()).unwrap();
        let mut f = Findings::new();
        validate_frame(&frame, version, &mut f);
        f
    }

    fn has(f: &Findings<16>, v: Violation) -> bool {
        f.contains(FindingKind::ProtocolViolation(v))
    }

    #[test]
    fn clean_pingreq_has_no_violations() {
        let f = violations(&[0xC0, 0x00], ProtocolVersion::V3_1_1);
        assert!(f.is_empty());
    }

    #[test]
    fn pingreq_with_flags_and_body() {
        // 0xC1: PINGREQ with flag bit 0 set; remaining length 1, one body byte.
        let f = violations(&[0xC1, 0x01, 0x00], ProtocolVersion::V3_1_1);
        assert!(has(
            &f,
            Violation::InvalidFixedHeaderFlags {
                packet_type: PacketType::Pingreq,
                flags: 1
            }
        ));
        assert!(has(
            &f,
            Violation::UnexpectedRemainingLength {
                packet_type: PacketType::Pingreq,
                expected: 0,
                actual: 1
            }
        ));
    }

    #[test]
    fn reserved_types() {
        let f = violations(&[0x00, 0x00], ProtocolVersion::V3_1_1);
        assert!(has(&f, Violation::ReservedPacketType(PacketType::Reserved)));
        let f = violations(&[0xF0, 0x00], ProtocolVersion::V3_1_1);
        assert!(has(&f, Violation::ReservedPacketType(PacketType::Auth)));
        // AUTH is valid in 5.0.
        let f = violations(&[0xF0, 0x00], ProtocolVersion::V5);
        assert!(f.is_empty());
    }

    #[test]
    fn non_minimal_length_only_in_v5() {
        // DISCONNECT with remaining length 0 encoded as 0x80 0x00.
        let f = violations(&[0xE0, 0x80, 0x00], ProtocolVersion::V5);
        assert!(has(&f, Violation::NonMinimalRemainingLength));
        let f = violations(&[0xE0, 0x80, 0x00], ProtocolVersion::V3_1_1);
        assert!(!has(&f, Violation::NonMinimalRemainingLength));
    }

    #[test]
    fn zero_packet_identifier_in_puback() {
        let f = violations(&[0x40, 0x02, 0x00, 0x00], ProtocolVersion::V3_1_1);
        assert!(has(&f, Violation::ZeroPacketIdentifier));
    }

    #[test]
    fn short_puback() {
        // PUBACK with remaining length 1: too short in every version.
        let f = violations(&[0x40, 0x01, 0x07], ProtocolVersion::V5);
        assert!(has(
            &f,
            Violation::UnexpectedRemainingLength {
                packet_type: PacketType::Puback,
                expected: 2,
                actual: 1
            }
        ));
    }
}
