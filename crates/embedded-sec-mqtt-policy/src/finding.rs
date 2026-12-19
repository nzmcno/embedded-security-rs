//! Typed findings and a fixed-capacity findings buffer.

use crate::{ConnackStatus, Error, PacketType, TopicError};

/// Severity of a finding. Ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational; no action implied.
    Info,
    /// Low risk or hygiene issue.
    Low,
    /// Should be reviewed.
    Medium,
    /// Significant exposure.
    High,
}

/// A normative MQTT rule broken by an otherwise decodable packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Violation {
    /// Packet type 0, or type 15 outside MQTT 5.0.
    ReservedPacketType(PacketType),
    /// Fixed-header flags differ from the value required for the type.
    InvalidFixedHeaderFlags {
        /// Packet type.
        packet_type: PacketType,
        /// Flags received.
        flags: u8,
    },
    /// Remaining Length not encoded in the minimum number of bytes (MQTT 5.0 §1.5.5).
    NonMinimalRemainingLength,
    /// Remaining Length differs from the fixed size defined for the type.
    UnexpectedRemainingLength {
        /// Packet type.
        packet_type: PacketType,
        /// Required (3.x) or minimum (5.0) length.
        expected: u32,
        /// Length received.
        actual: u32,
    },
    /// Protocol name and level do not belong together (e.g. `MQTT` with level 3).
    ProtocolNameLevelMismatch {
        /// Level received.
        level: u8,
    },
    /// CONNECT reserved flag (bit 0) set.
    ConnectReservedFlagSet,
    /// Will QoS or will retain set while the will flag is 0.
    WillFieldsWithoutWillFlag,
    /// Will QoS bits equal 3.
    InvalidWillQos,
    /// Password flag set without user name flag (MQTT 3.1 / 3.1.1 only).
    PasswordWithoutUsername,
    /// Zero-length client identifier with clean session 0 (MQTT 3.1.1).
    EmptyClientIdWithoutCleanSession,
    /// MQTT 3.1 client identifier outside 1..=23 bytes.
    ClientIdLengthOutOfRange {
        /// Length received.
        len: u16,
    },
    /// The will topic is not a valid topic name.
    InvalidWillTopic(TopicError),
    /// CONNACK acknowledge flags bits 7..1 set.
    ConnackReservedFlagsSet,
    /// Session Present set together with a non-zero return/reason code.
    SessionPresentWithRefusal,
    /// CONNACK code not defined for the protocol version.
    InvalidConnackCode(u8),
    /// PUBLISH QoS bits equal 3.
    InvalidPublishQos,
    /// PUBLISH DUP flag set with QoS 0.
    DupFlagWithQos0,
    /// PUBLISH topic name invalid (wildcards; empty in 3.x).
    InvalidTopicName(TopicError),
    /// Packet identifier 0 where a non-zero identifier is required.
    ZeroPacketIdentifier,
    /// SUBSCRIBE or UNSUBSCRIBE without any topic filter.
    EmptySubscriptionList,
    /// A topic filter breaks the wildcard rules.
    InvalidTopicFilter(TopicError),
    /// Reserved bits of a SUBSCRIBE options byte set.
    SubscriptionOptionsReservedBits(u8),
    /// Requested QoS bits equal 3.
    InvalidSubscriptionQos,
    /// MQTT 5.0 Retain Handling value 3.
    InvalidRetainHandling,
    /// MQTT 5.0 No Local flag set on a shared (`$share/`) subscription.
    NoLocalOnSharedSubscription,
}

/// What was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// A normative protocol rule was broken.
    ProtocolViolation(Violation),
    /// The packet could not be decoded.
    MalformedPacket(Error),
    /// Caller metadata says the connection is not protected by TLS.
    PlaintextTransport,
    /// User name or password sent on a plaintext connection.
    CredentialsOverPlaintext,
    /// CONNECT without a user name.
    AnonymousConnect,
    /// Keep alive 0: the server cannot detect half-open connections.
    KeepAliveDisabled,
    /// Keep alive above the policy maximum.
    KeepAliveExcessive {
        /// Keep alive received, seconds.
        secs: u16,
    },
    /// Remaining Length above the policy maximum.
    OversizedPacket {
        /// Remaining Length received.
        remaining_length: u32,
    },
    /// A subscription matches every non-`$` topic (`#`, `+/#`, ...).
    SubscribeAllTopics,
    /// A wildcard subscription below `$SYS` (broker internals).
    SysTopicWildcardSubscription,
    /// Retained PUBLISH on a caller-designated sensitive topic prefix.
    RetainedOnSensitiveTopic,
    /// Retained will message on a caller-designated sensitive topic prefix.
    RetainedWillOnSensitiveTopic,
    /// The server refused the connection.
    ConnectionRefused(ConnackStatus),
    /// QoS 2 PUBLISH count inside the policy window exceeded the threshold.
    Qos2Storm {
        /// QoS 2 publishes counted in the current window.
        publishes_in_window: u32,
    },
}

impl FindingKind {
    /// Default severity of this kind.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::CredentialsOverPlaintext => Severity::High,
            Self::ProtocolViolation(_)
            | Self::MalformedPacket(_)
            | Self::PlaintextTransport
            | Self::AnonymousConnect
            | Self::SubscribeAllTopics
            | Self::SysTopicWildcardSubscription
            | Self::RetainedOnSensitiveTopic
            | Self::RetainedWillOnSensitiveTopic
            | Self::Qos2Storm { .. } => Severity::Medium,
            Self::KeepAliveDisabled | Self::KeepAliveExcessive { .. } | Self::OversizedPacket { .. } => {
                Severity::Low
            }
            Self::ConnectionRefused(_) => Severity::Info,
        }
    }
}

/// One finding: a kind plus its severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// What was observed.
    pub kind: FindingKind,
    /// How severe it is.
    pub severity: Severity,
}

impl From<FindingKind> for Finding {
    fn from(kind: FindingKind) -> Self {
        Self {
            kind,
            severity: kind.severity(),
        }
    }
}

/// Fixed-capacity findings buffer. Findings beyond `N` are counted in
/// [`Findings::dropped`] and discarded.
///
/// RAM: `N * size_of::<Option<Finding>>()` plus two counters (estimate).
#[derive(Debug, Clone)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: u32,
}

impl<const N: usize> Findings<N> {
    /// Empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Stores a finding; returns `false` (and counts it as dropped) when full.
    pub fn push(&mut self, finding: Finding) -> bool {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len += 1;
                true
            }
            None => {
                self.dropped = self.dropped.saturating_add(1);
                false
            }
        }
    }

    /// Stores a finding of `kind` with its default severity.
    pub fn record(&mut self, kind: FindingKind) -> bool {
        self.push(Finding::from(kind))
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when nothing is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings discarded because the buffer was full (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Removes all findings and resets the dropped counter.
    pub fn clear(&mut self) {
        self.items = [None; N];
        self.len = 0;
        self.dropped = 0;
    }

    /// Iterates the stored findings in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// `true` if a finding of exactly `kind` is stored.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> bool {
        self.iter().any(|f| f.kind == kind)
    }

    /// Highest stored severity, if any.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(|f| f.severity).max()
    }
}

impl<const N: usize> Default for Findings<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_and_dropped() {
        let mut f: Findings<2> = Findings::new();
        assert!(f.is_empty());
        assert!(f.record(FindingKind::AnonymousConnect));
        assert!(f.record(FindingKind::PlaintextTransport));
        assert!(!f.record(FindingKind::KeepAliveDisabled));
        assert!(!f.record(FindingKind::KeepAliveDisabled));
        assert_eq!(f.len(), 2);
        assert_eq!(f.dropped(), 2);
        assert!(f.contains(FindingKind::AnonymousConnect));
        assert!(!f.contains(FindingKind::KeepAliveDisabled));
        assert_eq!(f.max_severity(), Some(Severity::Medium));
        f.clear();
        assert!(f.is_empty());
        assert_eq!(f.dropped(), 0);
        assert_eq!(f.max_severity(), None);
    }

    #[test]
    fn zero_capacity_counts_everything_as_dropped() {
        let mut f: Findings<0> = Findings::new();
        assert!(!f.record(FindingKind::AnonymousConnect));
        assert_eq!(f.dropped(), 1);
        assert_eq!(f.iter().count(), 0);
    }

    #[test]
    fn severities() {
        assert_eq!(FindingKind::CredentialsOverPlaintext.severity(), Severity::High);
        assert_eq!(
            FindingKind::ConnectionRefused(ConnackStatus::NotAuthorized).severity(),
            Severity::Info
        );
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Low > Severity::Info);
    }
}
