//! Typed deviations and the bounded output buffer.

use core::fmt;

use crate::types::{HostId, Protocol, Service};

/// A difference between observed metadata and the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Deviation {
    /// A host not matching any expected host was observed.
    UnknownHost {
        /// Observed identity.
        host: HostId,
        /// Observation time.
        at_ms: u64,
    },
    /// A service not listed in the baseline was observed.
    UnknownService {
        /// Observed service.
        service: Service,
        /// Observation time.
        at_ms: u64,
    },
    /// A protocol not listed in the baseline was observed.
    UnexpectedProtocol {
        /// Observed protocol.
        protocol: Protocol,
        /// Observation time.
        at_ms: u64,
    },
    /// A required host was not observed within the missing-host timeout.
    HostMissing {
        /// Index into [`Baseline::hosts`](crate::Baseline::hosts).
        baseline_index: usize,
        /// Expected identity.
        host: HostId,
        /// Last time the host was observed, `None` if never since start.
        last_seen_ms: Option<u64>,
        /// Time of the check.
        at_ms: u64,
    },
    /// More new unknown hosts appeared in the current window than allowed.
    RateExceeded {
        /// New unknown hosts counted in the current window so far.
        new_hosts: u32,
        /// Configured limit.
        limit: u32,
        /// Start of the current fixed window.
        window_start_ms: u64,
        /// Observation time.
        at_ms: u64,
    },
}

/// Discriminant of a [`Deviation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DeviationKind {
    /// [`Deviation::UnknownHost`].
    UnknownHost,
    /// [`Deviation::UnknownService`].
    UnknownService,
    /// [`Deviation::UnexpectedProtocol`].
    UnexpectedProtocol,
    /// [`Deviation::HostMissing`].
    HostMissing,
    /// [`Deviation::RateExceeded`].
    RateExceeded,
}

impl fmt::Display for DeviationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownHost => "unknown host",
            Self::UnknownService => "unknown service",
            Self::UnexpectedProtocol => "unexpected protocol",
            Self::HostMissing => "expected host missing",
            Self::RateExceeded => "new-host rate exceeded",
        })
    }
}

/// Deduplication key: deviations with equal keys are suppressed within the
/// suppression window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DeviationKey {
    UnknownHost(HostId),
    UnknownService(Service),
    UnexpectedProtocol(Protocol),
    HostMissing(usize),
    RateExceeded,
}

impl Deviation {
    /// Kind of deviation.
    #[must_use]
    pub const fn kind(&self) -> DeviationKind {
        match self {
            Self::UnknownHost { .. } => DeviationKind::UnknownHost,
            Self::UnknownService { .. } => DeviationKind::UnknownService,
            Self::UnexpectedProtocol { .. } => DeviationKind::UnexpectedProtocol,
            Self::HostMissing { .. } => DeviationKind::HostMissing,
            Self::RateExceeded { .. } => DeviationKind::RateExceeded,
        }
    }

    /// Time the deviation was detected.
    #[must_use]
    pub const fn at_ms(&self) -> u64 {
        match self {
            Self::UnknownHost { at_ms, .. }
            | Self::UnknownService { at_ms, .. }
            | Self::UnexpectedProtocol { at_ms, .. }
            | Self::HostMissing { at_ms, .. }
            | Self::RateExceeded { at_ms, .. } => *at_ms,
        }
    }

    pub(crate) const fn key(&self) -> DeviationKey {
        match self {
            Self::UnknownHost { host, .. } => DeviationKey::UnknownHost(*host),
            Self::UnknownService { service, .. } => DeviationKey::UnknownService(*service),
            Self::UnexpectedProtocol { protocol, .. } => {
                DeviationKey::UnexpectedProtocol(*protocol)
            }
            Self::HostMissing { baseline_index, .. } => DeviationKey::HostMissing(*baseline_index),
            Self::RateExceeded { .. } => DeviationKey::RateExceeded,
        }
    }
}

/// Fixed-capacity output buffer for up to `M` deviations.
///
/// When full, further deviations are counted in [`dropped`](Self::dropped)
/// instead of being stored; nothing is discarded silently. Call
/// [`clear`](Self::clear) after consuming the contents.
#[derive(Debug, Clone)]
pub struct Deviations<const M: usize> {
    items: [Option<Deviation>; M],
    len: usize,
    dropped: u32,
}

impl<const M: usize> Deviations<M> {
    /// Creates an empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; M],
            len: 0,
            dropped: 0,
        }
    }

    pub(crate) fn push(&mut self, deviation: Deviation) {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(deviation);
                self.len += 1;
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// Number of stored deviations.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if nothing is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Deviations that did not fit since the last [`clear`](Self::clear)
    /// (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Stored deviation at `index`, in report order.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&Deviation> {
        if index >= self.len {
            return None;
        }
        self.items.get(index).and_then(Option::as_ref)
    }

    /// Iterates over stored deviations in report order.
    pub fn iter(&self) -> impl Iterator<Item = &Deviation> + '_ {
        self.items.iter().take(self.len).flatten()
    }

    /// Removes all stored deviations and resets the drop counter.
    pub fn clear(&mut self) {
        for slot in &mut self.items {
            *slot = None;
        }
        self.len = 0;
        self.dropped = 0;
    }
}

impl<const M: usize> Default for Deviations<M> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proto(n: u8) -> Deviation {
        Deviation::UnexpectedProtocol {
            protocol: Protocol::Ip(n),
            at_ms: u64::from(n),
        }
    }

    #[test]
    fn buffer_counts_drops_when_full() {
        let mut out: Deviations<2> = Deviations::new();
        out.push(proto(1));
        out.push(proto(2));
        out.push(proto(3));
        assert_eq!(out.len(), 2);
        assert_eq!(out.dropped(), 1);
        assert_eq!(out.get(0), Some(&proto(1)));
        assert_eq!(out.get(2), None);
        assert_eq!(out.iter().count(), 2);
        out.clear();
        assert!(out.is_empty());
        assert_eq!(out.dropped(), 0);
    }

    #[test]
    fn zero_capacity_buffer_only_counts() {
        let mut out: Deviations<0> = Deviations::new();
        out.push(proto(1));
        assert_eq!(out.len(), 0);
        assert_eq!(out.dropped(), 1);
    }

    #[test]
    fn kind_at_and_key() {
        let d = proto(7);
        assert_eq!(d.kind(), DeviationKind::UnexpectedProtocol);
        assert_eq!(d.at_ms(), 7);
        assert_eq!(d.key(), DeviationKey::UnexpectedProtocol(Protocol::Ip(7)));
        let a = Deviation::HostMissing {
            baseline_index: 2,
            host: HostId::Mac(crate::types::MacAddr([2, 0, 0, 0, 0, 1])),
            last_seen_ms: None,
            at_ms: 1,
        };
        let b = Deviation::HostMissing {
            baseline_index: 2,
            host: HostId::Mac(crate::types::MacAddr([2, 0, 0, 0, 0, 1])),
            last_seen_ms: Some(0),
            at_ms: 99,
        };
        assert_eq!(a.key(), b.key(), "key ignores timestamps");
    }
}
