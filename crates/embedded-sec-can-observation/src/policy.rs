//! Caller-supplied expectations: known identifiers, periods, DLCs, bitrates and thresholds.

use crate::id::CanId;
use crate::timing::{BusTiming, StuffingAssumption};

/// Expected period of a cyclic message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeriodRule {
    /// Expected interval between frames, µs.
    pub expected_us: u32,
    /// Allowed absolute deviation, µs. An interval deviates when `|interval − expected|`
    /// is strictly greater than this.
    pub tolerance_us: u32,
}

/// Expectations for one identifier. Its presence in [`CanPolicy::rules`] makes the ID "known".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdRule {
    id: CanId,
    period: Option<PeriodRule>,
    dlc: Option<u8>,
}

impl IdRule {
    /// A known identifier without further expectations.
    #[must_use]
    pub const fn new(id: CanId) -> Self {
        Self {
            id,
            period: None,
            dlc: None,
        }
    }

    /// Expect a period of `expected_us` ± `tolerance_us`.
    #[must_use]
    pub const fn with_period(self, expected_us: u32, tolerance_us: u32) -> Self {
        Self {
            period: Some(PeriodRule {
                expected_us,
                tolerance_us,
            }),
            ..self
        }
    }

    /// Expect this DLC on every frame.
    #[must_use]
    pub const fn with_dlc(self, dlc: u8) -> Self {
        Self {
            dlc: Some(dlc),
            ..self
        }
    }

    /// Identifier.
    #[must_use]
    pub const fn id(&self) -> CanId {
        self.id
    }

    /// Period expectation.
    #[must_use]
    pub const fn period(&self) -> Option<PeriodRule> {
        self.period
    }

    /// DLC expectation.
    #[must_use]
    pub const fn dlc(&self) -> Option<u8> {
        self.dlc
    }
}

/// Observation policy. Build with [`CanPolicy::new`] and adjust public fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CanPolicy<'a> {
    /// Known identifiers and their expectations (linear search; keep it small).
    pub rules: &'a [IdRule],
    /// Report identifiers that are not in `rules` (`UnknownId`).
    pub flag_unknown_ids: bool,
    /// Bitrates for bus-load estimation; `None` disables it.
    pub timing: Option<BusTiming>,
    /// Stuffing assumption for bus-load estimation.
    pub stuffing: StuffingAssumption,
    /// Error frames within `error_window_us` that trigger `ErrorBurst` (0 disables).
    pub error_burst_threshold: u16,
    /// Error counting window, µs.
    pub error_window_us: u64,
}

impl<'a> CanPolicy<'a> {
    /// Policy with the given rules. `flag_unknown_ids` is `true` when `rules` is non-empty
    /// (an allowlist was supplied). Bus-load estimation is off until `timing` is set. Error
    /// bursts default to 16 error frames per second; this is a crate default, not a value from
    /// ISO 11898.
    #[must_use]
    pub const fn new(rules: &'a [IdRule]) -> Self {
        Self {
            rules,
            flag_unknown_ids: !rules.is_empty(),
            timing: None,
            stuffing: StuffingAssumption::WorstCase,
            error_burst_threshold: 16,
            error_window_us: 1_000_000,
        }
    }

    /// Rule for `id`, if any.
    #[must_use]
    pub fn rule_for(&self, id: CanId) -> Option<&'a IdRule> {
        self.rules.iter().find(|r| r.id == id)
    }
}

impl Default for CanPolicy<'_> {
    fn default() -> Self {
        Self::new(&[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_and_lookup() {
        let a = CanId::standard(0x100).unwrap();
        let b = CanId::extended(0x100).unwrap();
        let rules = [IdRule::new(a).with_period(10_000, 500).with_dlc(8)];
        let p = CanPolicy::new(&rules);
        assert!(p.flag_unknown_ids);
        let r = p.rule_for(a).unwrap();
        assert_eq!(r.dlc(), Some(8));
        assert_eq!(
            r.period(),
            Some(PeriodRule {
                expected_us: 10_000,
                tolerance_us: 500
            })
        );
        assert!(p.rule_for(b).is_none());
    }

    #[test]
    fn default_has_no_allowlist() {
        let p = CanPolicy::default();
        assert!(!p.flag_unknown_ids);
        assert!(p.rules.is_empty());
        assert!(p.timing.is_none());
    }
}
