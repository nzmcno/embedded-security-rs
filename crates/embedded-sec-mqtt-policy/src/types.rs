//! Protocol code points: protocol version, packet type, QoS.

/// MQTT protocol version, identified by the CONNECT protocol level byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProtocolVersion {
    /// MQTT 3.1 (protocol name `MQIsdp`, level 3).
    V3_1,
    /// MQTT 3.1.1 (protocol name `MQTT`, level 4).
    V3_1_1,
    /// MQTT 5.0 (protocol name `MQTT`, level 5).
    V5,
}

impl ProtocolVersion {
    /// Maps a CONNECT protocol level to a version; `None` for unsupported levels.
    #[must_use]
    pub const fn from_level(level: u8) -> Option<Self> {
        match level {
            3 => Some(Self::V3_1),
            4 => Some(Self::V3_1_1),
            5 => Some(Self::V5),
            _ => None,
        }
    }

    /// The CONNECT protocol level byte of this version.
    #[must_use]
    pub const fn level(self) -> u8 {
        match self {
            Self::V3_1 => 3,
            Self::V3_1_1 => 4,
            Self::V5 => 5,
        }
    }

    /// `true` for MQTT 5.0 (packets carry property blocks).
    #[must_use]
    pub const fn is_v5(self) -> bool {
        matches!(self, Self::V5)
    }
}

/// CONNECT protocol name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolName {
    /// `MQTT` (3.1.1 and 5.0).
    Mqtt,
    /// `MQIsdp` (3.1).
    MqIsdp,
}

/// MQTT control packet type: the high nibble of the first fixed-header byte
/// (MQTT 3.1.1 §2.2.1, MQTT 5.0 §2.1.2). All 16 nibble values are represented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacketType {
    /// 0: reserved in every version.
    Reserved,
    /// 1: client request to connect.
    Connect,
    /// 2: connect acknowledgement.
    Connack,
    /// 3: publish message.
    Publish,
    /// 4: QoS 1 publish acknowledgement.
    Puback,
    /// 5: QoS 2 publish received.
    Pubrec,
    /// 6: QoS 2 publish release.
    Pubrel,
    /// 7: QoS 2 publish complete.
    Pubcomp,
    /// 8: subscribe request.
    Subscribe,
    /// 9: subscribe acknowledgement.
    Suback,
    /// 10: unsubscribe request.
    Unsubscribe,
    /// 11: unsubscribe acknowledgement.
    Unsuback,
    /// 12: ping request.
    Pingreq,
    /// 13: ping response.
    Pingresp,
    /// 14: disconnect notification.
    Disconnect,
    /// 15: AUTH in MQTT 5.0; reserved in 3.1 and 3.1.1.
    Auth,
}

impl PacketType {
    /// Maps the low four bits of `nibble` to a packet type.
    #[must_use]
    pub const fn from_nibble(nibble: u8) -> Self {
        match nibble & 0x0F {
            0 => Self::Reserved,
            1 => Self::Connect,
            2 => Self::Connack,
            3 => Self::Publish,
            4 => Self::Puback,
            5 => Self::Pubrec,
            6 => Self::Pubrel,
            7 => Self::Pubcomp,
            8 => Self::Subscribe,
            9 => Self::Suback,
            10 => Self::Unsubscribe,
            11 => Self::Unsuback,
            12 => Self::Pingreq,
            13 => Self::Pingresp,
            14 => Self::Disconnect,
            _ => Self::Auth,
        }
    }

    /// The packet type nibble (0..=15).
    #[must_use]
    pub const fn nibble(self) -> u8 {
        match self {
            Self::Reserved => 0,
            Self::Connect => 1,
            Self::Connack => 2,
            Self::Publish => 3,
            Self::Puback => 4,
            Self::Pubrec => 5,
            Self::Pubrel => 6,
            Self::Pubcomp => 7,
            Self::Subscribe => 8,
            Self::Suback => 9,
            Self::Unsubscribe => 10,
            Self::Unsuback => 11,
            Self::Pingreq => 12,
            Self::Pingresp => 13,
            Self::Disconnect => 14,
            Self::Auth => 15,
        }
    }

    /// Fixed-header flag nibble required for this packet type
    /// (MQTT 3.1.1 Table 2.2, MQTT 5.0 Table 2-2).
    ///
    /// `None` for PUBLISH (flags carry DUP/QoS/RETAIN) and for the reserved
    /// type 0 (no defined flags).
    #[must_use]
    pub const fn required_flags(self) -> Option<u8> {
        match self {
            Self::Publish | Self::Reserved => None,
            Self::Pubrel | Self::Subscribe | Self::Unsubscribe => Some(0b0010),
            _ => Some(0),
        }
    }
}

/// Quality of service level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QoS {
    /// 0: at most once.
    AtMostOnce,
    /// 1: at least once.
    AtLeastOnce,
    /// 2: exactly once.
    ExactlyOnce,
}

impl QoS {
    /// Maps two QoS bits to a level; `None` for the invalid value 3.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            0 => Some(Self::AtMostOnce),
            1 => Some(Self::AtLeastOnce),
            2 => Some(Self::ExactlyOnce),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_type_round_trip_all_nibbles() {
        for n in 0u8..=15 {
            assert_eq!(PacketType::from_nibble(n).nibble(), n);
        }
        // Only the low nibble is used.
        assert_eq!(PacketType::from_nibble(0x31), PacketType::Connect);
    }

    #[test]
    fn required_flags_table() {
        assert_eq!(PacketType::Connect.required_flags(), Some(0));
        assert_eq!(PacketType::Pubrel.required_flags(), Some(2));
        assert_eq!(PacketType::Subscribe.required_flags(), Some(2));
        assert_eq!(PacketType::Unsubscribe.required_flags(), Some(2));
        assert_eq!(PacketType::Publish.required_flags(), None);
        assert_eq!(PacketType::Auth.required_flags(), Some(0));
    }

    #[test]
    fn version_levels() {
        assert_eq!(ProtocolVersion::from_level(3), Some(ProtocolVersion::V3_1));
        assert_eq!(ProtocolVersion::from_level(4), Some(ProtocolVersion::V3_1_1));
        assert_eq!(ProtocolVersion::from_level(5), Some(ProtocolVersion::V5));
        assert_eq!(ProtocolVersion::from_level(2), None);
        assert_eq!(ProtocolVersion::from_level(6), None);
        assert_eq!(ProtocolVersion::V5.level(), 5);
        assert!(ProtocolVersion::V5.is_v5());
        assert!(!ProtocolVersion::V3_1_1.is_v5());
    }

    #[test]
    fn qos_bits() {
        assert_eq!(QoS::from_bits(0), Some(QoS::AtMostOnce));
        assert_eq!(QoS::from_bits(2), Some(QoS::ExactlyOnce));
        assert_eq!(QoS::from_bits(3), None);
    }
}
