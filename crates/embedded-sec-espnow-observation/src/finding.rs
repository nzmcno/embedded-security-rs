//! Findings and the bounded output buffer.

use core::fmt;

use crate::baseline::ListStatus;
use crate::frame::{ProtectedGuess, VersionSet};
use crate::issues::Issues;
use crate::mac::MacAddr;

/// Severity of a finding. The scale is this crate's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// Minor, or a weak hint.
    Low,
    /// Should be looked at.
    Medium,
    /// Should be looked at first.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// What was found, with evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// Unicast frame without protection: everybody nearby can read it, and
    /// anybody can send one like it. The application may still encrypt the
    /// body itself; this crate cannot see that.
    UnprotectedUnicast {
        /// Body length.
        body_len: u16,
    },
    /// Broadcast or multicast frame. ESP-NOW cannot protect these, so this is
    /// by design, but the content is public.
    UnprotectedGroup {
        /// Body length.
        body_len: u16,
    },
    /// The link was seen protected and now has an unprotected frame. Either
    /// the configuration changed, or somebody else uses the sender's address.
    /// The unprotected frame is certain; that the earlier frames were ESP-NOW
    /// is only as certain as `earlier` says.
    ProtectionDropped {
        /// How well the earlier protected frames matched ESP-NOW.
        earlier: ProtectedGuess,
    },
    /// The baseline requires protection for this link.
    ProtectionMissing {
        /// The best match among earlier protected frames, if there were any.
        earlier: Option<ProtectedGuess>,
    },
    /// The sender is not in the baseline.
    UnknownSender {
        /// Whether the receiver is in the baseline.
        receiver: ListStatus,
        /// `true` if the receiver is a group address.
        group: bool,
        /// `None` for a readable frame. Otherwise the frame is protected and
        /// may not be ESP-NOW at all.
        protected: Option<ProtectedGuess>,
    },
    /// A listed device sends to a device that is not in the baseline.
    UnknownReceiver,
    /// The baseline has a list of links without this one. Both devices are
    /// listed, or a listed device sends to a group address.
    UnexpectedLink,
    /// Hint: the random value (readable frame) or the packet number (protected
    /// frame) was used before, and this is not an ordinary retry. Possible
    /// causes: a replay, a capture that contains frames twice, or a device
    /// that starts again with the same packet number.
    RepeatedFrame {
        /// `true` if the packet number was compared, `false` for the random
        /// value.
        protected: bool,
        /// `true` if the sequence number is the same too.
        same_sequence: bool,
        /// Retry bit of the repeated frame.
        retry_bit: bool,
        /// Time since the value was first seen.
        age_ms: u64,
    },
    /// Hint: the CCMP packet number is lower than that of the previous frame.
    /// Possible causes: a replay, a second device, or a restart. A restart
    /// that begins again at a low packet number with the same key would use
    /// packet numbers twice, which CCMP does not allow.
    PacketNumberWentBack {
        /// Previous packet number.
        previous: u64,
        /// Packet number of this frame.
        observed: u64,
    },
    /// Hint: sequence numbers went back several times within a short time.
    /// Possible cause: two devices send with the same address.
    SequenceMismatch {
        /// Steps back within the configured time.
        steps: u32,
    },
    /// Hint: the signal level jumped several times within a short time.
    /// Possible causes: two devices with the same address, or movement.
    SignalMismatch {
        /// Jumps within the configured time.
        jumps: u32,
        /// Size of the last jump in dB.
        last_jump_db: u16,
    },
    /// Hint: more frames on one link than configured.
    HighLinkRate {
        /// Frames so far in the current window.
        frames: u32,
        /// Configured limit.
        limit: u32,
    },
    /// Hint: more ESP-NOW frames from all senders than configured. The
    /// addresses are those of the frame that exceeded the limit.
    HighTotalRate {
        /// Frames so far in the current window.
        frames: u32,
        /// Configured limit.
        limit: u32,
    },
    /// The frame deviates from the documented format.
    Malformed {
        /// The deviations.
        issues: Issues,
        /// Octets after the last vendor element.
        trailing_len: usize,
    },
    /// The version is neither 1.0 nor 2.0.
    UnknownVersion {
        /// All versions in the frame.
        versions: VersionSet,
    },
    /// Espressif vendor action frame without an ESP-NOW element. Another
    /// Espressif protocol, or a damaged frame.
    EspressifOther {
        /// Type of the first element with Espressif's OUI, if any.
        first_type: Option<u8>,
        /// Deviations found while reading.
        issues: Issues,
    },
}

impl FindingKind {
    /// Number of the finding, 1 to 16. Used for suppression bits.
    pub(crate) const fn number(&self) -> u8 {
        match self {
            Self::UnprotectedUnicast { .. } => 1,
            Self::UnprotectedGroup { .. } => 2,
            Self::ProtectionDropped { .. } => 3,
            Self::ProtectionMissing { .. } => 4,
            Self::UnknownSender { .. } => 5,
            Self::UnknownReceiver => 6,
            Self::UnexpectedLink => 7,
            Self::RepeatedFrame { .. } => 8,
            Self::PacketNumberWentBack { .. } => 9,
            Self::SequenceMismatch { .. } => 10,
            Self::SignalMismatch { .. } => 11,
            Self::HighLinkRate { .. } => 12,
            Self::HighTotalRate { .. } => 13,
            Self::Malformed { .. } => 14,
            Self::UnknownVersion { .. } => 15,
            Self::EspressifOther { .. } => 16,
        }
    }

    /// Stable code, `ENO-001` to `ENO-016`.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnprotectedUnicast { .. } => "ENO-001",
            Self::UnprotectedGroup { .. } => "ENO-002",
            Self::ProtectionDropped { .. } => "ENO-003",
            Self::ProtectionMissing { .. } => "ENO-004",
            Self::UnknownSender { .. } => "ENO-005",
            Self::UnknownReceiver => "ENO-006",
            Self::UnexpectedLink => "ENO-007",
            Self::RepeatedFrame { .. } => "ENO-008",
            Self::PacketNumberWentBack { .. } => "ENO-009",
            Self::SequenceMismatch { .. } => "ENO-010",
            Self::SignalMismatch { .. } => "ENO-011",
            Self::HighLinkRate { .. } => "ENO-012",
            Self::HighTotalRate { .. } => "ENO-013",
            Self::Malformed { .. } => "ENO-014",
            Self::UnknownVersion { .. } => "ENO-015",
            Self::EspressifOther { .. } => "ENO-016",
        }
    }

    /// Severity on this crate's own scale.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::ProtectionDropped { .. } | Self::ProtectionMissing { .. } => Severity::High,
            Self::UnknownSender {
                receiver, group, ..
            } => match (receiver, group) {
                (ListStatus::Listed, _) => Severity::High,
                (_, true) => Severity::Medium,
                _ => Severity::Low,
            },
            Self::UnprotectedUnicast { .. }
            | Self::UnknownReceiver
            | Self::UnexpectedLink
            | Self::RepeatedFrame { .. }
            | Self::PacketNumberWentBack { .. }
            | Self::Malformed { .. } => Severity::Medium,
            Self::UnprotectedGroup { .. }
            | Self::SequenceMismatch { .. }
            | Self::SignalMismatch { .. }
            | Self::HighLinkRate { .. }
            | Self::HighTotalRate { .. }
            | Self::UnknownVersion { .. } => Severity::Low,
            Self::EspressifOther { .. } => Severity::Info,
        }
    }

    /// `true` if the finding rests on a rule of thumb and has known harmless
    /// causes.
    #[must_use]
    pub const fn is_hint(&self) -> bool {
        matches!(
            self,
            Self::RepeatedFrame { .. }
                | Self::PacketNumberWentBack { .. }
                | Self::SequenceMismatch { .. }
                | Self::SignalMismatch { .. }
                | Self::HighLinkRate { .. }
                | Self::HighTotalRate { .. }
        )
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnprotectedUnicast { body_len } => {
                write!(f, "unprotected unicast frame, {body_len} body octets")
            }
            Self::UnprotectedGroup { body_len } => write!(
                f,
                "group frame, public by design, {body_len} body octets"
            ),
            Self::ProtectionDropped { earlier } => f.write_str(match earlier {
                ProtectedGuess::Likely => "link was seen protected and is now unprotected",
                _ => "link was seen protected (weaker match) and is now unprotected",
            }),
            Self::ProtectionMissing { .. } => {
                f.write_str("baseline requires protection, frame is unprotected")
            }
            Self::UnknownSender {
                receiver,
                protected,
                ..
            } => {
                f.write_str("sender is not in the baseline")?;
                if matches!(receiver, ListStatus::Listed) {
                    f.write_str(", receiver is")?;
                }
                if protected.is_some() {
                    f.write_str(" (protected frame, may not be ESP-NOW)")?;
                }
                Ok(())
            }
            Self::UnknownReceiver => f.write_str("receiver is not in the baseline"),
            Self::UnexpectedLink => f.write_str("sender is in the baseline, this link is not"),
            Self::RepeatedFrame {
                protected, age_ms, ..
            } => {
                let value = if *protected {
                    "packet number"
                } else {
                    "random value"
                };
                write!(f, "{value} was used before, {age_ms} ms ago")
            }
            Self::PacketNumberWentBack { previous, observed } => {
                write!(f, "packet number went back from {previous} to {observed}")
            }
            Self::SequenceMismatch { steps } => {
                write!(f, "sequence numbers went back {steps} times")
            }
            Self::SignalMismatch {
                jumps,
                last_jump_db,
            } => write!(
                f,
                "signal level jumped {jumps} times, last by {last_jump_db} dB"
            ),
            Self::HighLinkRate { frames, limit } => {
                write!(f, "{frames} frames on this link, limit {limit}")
            }
            Self::HighTotalRate { frames, limit } => {
                write!(f, "{frames} ESP-NOW frames in total, limit {limit}")
            }
            Self::Malformed { issues, .. } => write!(f, "deviates from the format: {issues}"),
            Self::UnknownVersion { .. } => f.write_str("unknown ESP-NOW version"),
            Self::EspressifOther { first_type, .. } => match first_type {
                Some(value) => write!(f, "Espressif action frame of type {value}, not ESP-NOW"),
                None => f.write_str("Espressif action frame without a readable type"),
            },
        }
    }
}

/// One finding with the frame it belongs to.
///
/// `Display` prints one line without full addresses:
/// `ENO-001 [medium] t=120 ms ch=6 rssi=-48 dBm 02:00:00:**:**:** ->
/// 02:00:00:**:**:**: unprotected unicast frame, 5 body octets`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// What was found.
    pub kind: FindingKind,
    /// Sender address of the frame.
    pub sender: MacAddr,
    /// Receiver address of the frame.
    pub receiver: MacAddr,
    /// Receive time given by the caller.
    pub at_ms: u64,
    /// Channel given by the caller.
    pub channel: Option<u8>,
    /// Signal strength given by the caller.
    pub rssi_dbm: Option<i8>,
}

impl Finding {
    /// Stable code, see [`FindingKind::code`].
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    /// Severity, see [`FindingKind::severity`].
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.kind.severity()
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [{}", self.code(), self.severity())?;
        if self.kind.is_hint() {
            f.write_str(", hint")?;
        }
        write!(f, "] t={} ms", self.at_ms)?;
        if let Some(channel) = self.channel {
            write!(f, " ch={channel}")?;
        }
        if let Some(rssi) = self.rssi_dbm {
            write!(f, " rssi={rssi} dBm")?;
        }
        write!(
            f,
            " {} -> {}: {}",
            self.sender.redacted(),
            self.receiver.redacted(),
            self.kind
        )
    }
}

/// Output buffer for up to `M` findings.
///
/// If it is full, further findings are counted in
/// [`dropped`](Self::dropped). Read and [`clear`](Self::clear) it regularly.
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

    /// Stores a finding. `false` if there was no room; it is counted then.
    pub(crate) fn push(&mut self, finding: Finding) -> bool {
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

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing is stored. Check [`dropped`](Self::dropped) as well
    /// if `M` is 0.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit since the last [`clear`](Self::clear).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Stored findings in the order of their creation.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().take(self.len).flatten()
    }

    /// Removes all findings and resets the drop counter.
    pub fn clear(&mut self) {
        self.items = [None; M];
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
    use std::format;

    fn finding(kind: FindingKind) -> Finding {
        Finding {
            kind,
            sender: MacAddr::new([2, 0, 0, 0xab, 0xcd, 1]),
            receiver: MacAddr::new([2, 0, 0, 0xab, 0xcd, 2]),
            at_ms: 120,
            channel: Some(6),
            rssi_dbm: Some(-48),
        }
    }

    #[test]
    fn display_is_one_redacted_line() {
        let text = format!("{}", finding(FindingKind::UnprotectedUnicast { body_len: 5 }));
        assert_eq!(
            text,
            "ENO-001 [medium] t=120 ms ch=6 rssi=-48 dBm 02:00:00:**:**:** -> \
             02:00:00:**:**:**: unprotected unicast frame, 5 body octets"
        );
        let hint = format!("{}", finding(FindingKind::SequenceMismatch { steps: 3 }));
        assert!(hint.starts_with("ENO-010 [low, hint] t=120 ms"));
        // The text says how well the earlier frames matched.
        let dropped = |earlier| format!("{}", finding(FindingKind::ProtectionDropped { earlier }));
        assert!(!dropped(ProtectedGuess::Likely).contains("weaker match"));
        assert!(dropped(ProtectedGuess::Possible).contains("weaker match"));
        let debug = format!("{:?}", finding(FindingKind::UnknownReceiver));
        assert!(!debug.contains("cd"), "{debug}");
        assert!(!debug.contains("205"), "{debug}"); // 0xcd in decimal
    }

    #[test]
    fn severity_of_an_unknown_sender_depends_on_the_receiver() {
        let severity = |receiver, group| {
            FindingKind::UnknownSender {
                receiver,
                group,
                protected: None,
            }
            .severity()
        };
        assert_eq!(severity(ListStatus::Listed, false), Severity::High);
        assert_eq!(severity(ListStatus::NotChecked, true), Severity::Medium);
        assert_eq!(severity(ListStatus::NotListed, false), Severity::Low);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Low > Severity::Info);
    }

    #[test]
    fn buffer_counts_what_does_not_fit() {
        let mut out: Findings<1> = Findings::new();
        assert!(out.push(finding(FindingKind::UnknownReceiver)));
        assert!(!out.push(finding(FindingKind::UnexpectedLink)));
        assert_eq!(out.len(), 1);
        assert_eq!(out.dropped(), 1);
        assert_eq!(out.iter().next().map(Finding::code), Some("ENO-006"));
        out.clear();
        assert!(out.is_empty());
        assert_eq!(out.dropped(), 0);

        let mut none: Findings<0> = Findings::default();
        assert!(!none.push(finding(FindingKind::UnexpectedLink)));
        assert!(none.is_empty());
        assert_eq!(none.dropped(), 1);
    }
}
