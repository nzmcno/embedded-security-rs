//! Typed findings and a fixed-capacity findings buffer.

use crate::{Code, Error};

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

/// A CoAP rule broken by an otherwise decodable message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Violation {
    /// Code class 1, 3, 6 or 7 (reserved for CoAP over UDP, RFC 7252 §12.1).
    ReservedCodeClass(Code),
    /// Empty message (0.00) with a token, options or payload (§4.1).
    EmptyMessageNotEmpty,
    /// Reset message that is not Empty (§4.2, §4.3).
    ResetNotEmpty,
    /// Acknowledgement carrying a request code (§4.2).
    AckCarriesRequest,
    /// Non-confirmable Empty message (§4.3).
    NonConfirmableEmpty,
    /// Reserved option number 0, 128, 132, 136 or 140 (§12.2).
    ReservedOptionNumber(u16),
    /// Unrecognized critical option (§5.4.1).
    UnknownCriticalOption(u16),
    /// Non-repeatable option occurring more than once (§5.4.5).
    RepeatedNonRepeatableOption(u16),
    /// Option value length outside the defined range (§5.4.3).
    OptionLengthOutOfRange {
        /// Option number.
        number: u16,
        /// Value length received.
        len: u32,
    },
    /// String-format option that is not valid UTF-8 (§3.2).
    InvalidStringOption(u16),
    /// Block1/Block2 with SZX 7 (RFC 7959 §2.2).
    ReservedBlockSize(u16),
}

/// What was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// A protocol rule was broken.
    ProtocolViolation(Violation),
    /// An elective option occurrence broke the repeat (RFC 7252 §5.4.5) or
    /// length (§5.4.3) rule and was treated like an unrecognized elective
    /// option, i.e. ignored (§5.4.1). Carries the rule that was broken
    /// ([`Violation::RepeatedNonRepeatableOption`] or
    /// [`Violation::OptionLengthOutOfRange`]). Info severity; produced only
    /// when [`CoapPolicy::strict_elective_options`](crate::CoapPolicy::strict_elective_options)
    /// is `false` (the default).
    IgnoredElectiveOption(Violation),
    /// The datagram could not be decoded.
    MalformedMessage(Error),
    /// Object security required by policy but no OSCORE option (RFC 8613).
    MissingOscore,
    /// Proxy-Uri or Proxy-Scheme present (forward-proxy request).
    ProxyRequest,
    /// Uri-Host differs from the expected host.
    UriHostMismatch,
    /// Confirmable request sent to a multicast destination (RFC 7252 §8.1).
    ConfirmableMulticastRequest,
    /// Block size above the policy limit.
    BlockSizeExceedsLimit {
        /// Option number (23 or 27).
        number: u16,
        /// Block size in bytes.
        size: u16,
    },
    /// Announced or implied transfer size above the policy limit.
    TransferSizeExceedsLimit {
        /// Option number (Size1, Size2, Block1 or Block2).
        number: u16,
        /// Size in bytes.
        size: u32,
    },
    /// Active Observe registrations above the policy limit (RFC 7641).
    ObserveRegistrationLimitExceeded {
        /// Registrations counted when the limit was crossed.
        active: u16,
    },
}

impl FindingKind {
    /// Default severity of this kind.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::MissingOscore => Severity::High,
            Self::ProtocolViolation(_)
            | Self::MalformedMessage(_)
            | Self::ProxyRequest
            | Self::UriHostMismatch
            | Self::ConfirmableMulticastRequest
            | Self::ObserveRegistrationLimitExceeded { .. } => Severity::Medium,
            Self::BlockSizeExceedsLimit { .. } | Self::TransferSizeExceedsLimit { .. } => {
                Severity::Low
            }
            Self::IgnoredElectiveOption(_) => Severity::Info,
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
        let mut f: Findings<1> = Findings::new();
        assert!(f.record(FindingKind::ProxyRequest));
        assert!(!f.record(FindingKind::MissingOscore));
        assert_eq!(f.len(), 1);
        assert_eq!(f.dropped(), 1);
        assert_eq!(f.max_severity(), Some(Severity::Medium));
        f.clear();
        assert!(f.is_empty());
        assert_eq!(f.dropped(), 0);
    }

    #[test]
    fn severities() {
        assert_eq!(FindingKind::MissingOscore.severity(), Severity::High);
        assert_eq!(
            FindingKind::BlockSizeExceedsLimit { number: 23, size: 1024 }.severity(),
            Severity::Low
        );
        assert_eq!(
            FindingKind::ProtocolViolation(Violation::ResetNotEmpty).severity(),
            Severity::Medium
        );
        assert_eq!(
            FindingKind::IgnoredElectiveOption(Violation::RepeatedNonRepeatableOption(12))
                .severity(),
            Severity::Info
        );
    }
}
