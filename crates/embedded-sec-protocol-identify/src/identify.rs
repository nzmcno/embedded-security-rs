//! Aggregation: run enabled matchers, rank, bound the candidate list.

use crate::matchers::{Entry, TABLE};
use crate::types::{Confidence, Input, Match, Protocol, Transport};

/// Maximum candidates returned by [`identify`].
pub const MAX_CANDIDATES: usize = 4;

/// Set of enabled matchers (bit set over [`Protocol`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MatcherSet(u32);

impl MatcherSet {
    /// Every matcher enabled.
    pub const ALL: Self = Self((1 << Protocol::COUNT) - 1);
    /// No matcher enabled.
    pub const NONE: Self = Self(0);

    /// Whether `protocol`'s matcher is enabled.
    #[must_use]
    pub const fn contains(self, protocol: Protocol) -> bool {
        self.0 & (1 << protocol.bit()) != 0
    }

    /// This set with `protocol` enabled.
    #[must_use]
    pub const fn with(self, protocol: Protocol) -> Self {
        Self(self.0 | (1 << protocol.bit()))
    }

    /// This set with `protocol` disabled.
    #[must_use]
    pub const fn without(self, protocol: Protocol) -> Self {
        Self(self.0 & !(1 << protocol.bit()))
    }
}

impl Default for MatcherSet {
    fn default() -> Self {
        Self::ALL
    }
}

/// Identification configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Config {
    /// Matchers to run.
    pub enabled: MatcherSet,
}

impl Config {
    /// All matchers enabled.
    pub const DEFAULT: Self = Self {
        enabled: MatcherSet::ALL,
    };

    /// Configuration with the given matcher set.
    #[must_use]
    pub const fn new(enabled: MatcherSet) -> Self {
        Self { enabled }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Ranked identification result.
///
/// Empty (`is_unknown()`) when no enabled matcher matched; a port hint alone
/// never produces a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Identification {
    candidates: [Option<Match>; MAX_CANDIDATES],
    len: usize,
    omitted: usize,
    port_hint: Option<u16>,
}

impl Identification {
    const fn unknown(port_hint: Option<u16>) -> Self {
        Self {
            candidates: [None; MAX_CANDIDATES],
            len: 0,
            omitted: 0,
            port_hint,
        }
    }

    fn push(&mut self, candidate: Match) {
        match self.candidates.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(candidate);
                self.len = self.len.saturating_add(1);
            }
            None => self.omitted = self.omitted.saturating_add(1),
        }
    }

    /// Whether nothing was identified.
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        self.len == 0
    }

    /// The highest-ranked candidate.
    #[must_use]
    pub fn best(&self) -> Option<&Match> {
        self.candidates.first().and_then(Option::as_ref)
    }

    /// Candidates, best first: confidence descending, then port-consistent
    /// first, then table order.
    pub fn candidates(&self) -> impl Iterator<Item = &Match> + '_ {
        self.candidates.iter().filter_map(Option::as_ref)
    }

    /// Number of candidates returned.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Same as [`Identification::is_unknown`].
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Matches beyond [`MAX_CANDIDATES`] that were dropped (lowest ranked).
    #[must_use]
    pub const fn omitted(&self) -> usize {
        self.omitted
    }

    /// The caller's port hint, echoed for reporting.
    #[must_use]
    pub const fn port_hint(&self) -> Option<u16> {
        self.port_hint
    }

    /// The candidate for `protocol`, if present.
    #[must_use]
    pub fn get(&self, protocol: Protocol) -> Option<&Match> {
        self.candidates().find(|m| m.protocol == protocol)
    }
}

fn entry_for(protocol: Protocol) -> Option<&'static Entry> {
    TABLE.iter().find(|entry| entry.protocol == protocol)
}

fn run_entry(entry: &Entry, input: &Input<'_>) -> Option<Match> {
    let transport_ok = match input.transport() {
        None => true,
        Some(Transport::Tcp) => entry.tcp,
        Some(Transport::Udp) => entry.udp,
    };
    if !transport_ok {
        return None;
    }
    let found = (entry.matcher)(input.payload())?;
    Some(Match {
        protocol: entry.protocol,
        confidence: found.confidence,
        evidence: found.evidence,
        port_hint_consistent: input.port_hint().map(|port| entry.ports.contains(&port)),
    })
}

/// Runs one matcher. `None` means NoMatch (including a known transport the
/// protocol is not defined over).
#[must_use]
pub fn check(protocol: Protocol, input: &Input<'_>) -> Option<Match> {
    run_entry(entry_for(protocol)?, input)
}

/// Runs every enabled matcher and returns ranked, bounded candidates.
#[must_use]
pub fn identify(input: &Input<'_>, config: &Config) -> Identification {
    let mut found: [Option<Match>; Protocol::COUNT] = [None; Protocol::COUNT];
    for (slot, entry) in found.iter_mut().zip(TABLE.iter()) {
        if config.enabled.contains(entry.protocol) {
            *slot = run_entry(entry, input);
        }
    }
    let mut result = Identification::unknown(input.port_hint());
    for confidence in [
        Confidence::Certain,
        Confidence::High,
        Confidence::Medium,
        Confidence::Low,
    ] {
        for want_port_consistent in [true, false] {
            for candidate in found.iter().flatten() {
                let port_consistent = candidate.port_hint_consistent == Some(true);
                if candidate.confidence == confidence && port_consistent == want_port_consistent {
                    result.push(*candidate);
                }
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matcher_set_operations() {
        let set = MatcherSet::NONE.with(Protocol::Tls).with(Protocol::Quic);
        assert!(set.contains(Protocol::Tls));
        assert!(set.contains(Protocol::Quic));
        assert!(!set.contains(Protocol::Ssh));
        assert!(!set.without(Protocol::Tls).contains(Protocol::Tls));
        for protocol in Protocol::ALL {
            assert!(MatcherSet::ALL.contains(protocol));
            assert!(!MatcherSet::NONE.contains(protocol));
        }
    }

    #[test]
    fn every_protocol_has_entry() {
        for protocol in Protocol::ALL {
            assert!(entry_for(protocol).is_some());
        }
    }

    #[test]
    fn unknown_has_no_best() {
        let id = Identification::unknown(Some(80));
        assert!(id.is_unknown());
        assert_eq!(id.best(), None);
        assert_eq!(id.candidates().count(), 0);
        assert_eq!(id.port_hint(), Some(80));
    }
}
