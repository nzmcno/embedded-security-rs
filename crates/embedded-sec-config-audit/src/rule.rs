use core::fmt;

use crate::value::is_valid_key;
use crate::{ConfigValue, RuleError, RuleErrorKind};

/// Finding severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

impl Severity {
    /// Lowercase name used in exports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Secret quality policy for [`Check::Secret`].
///
/// `Debug` prints only the number of known defaults, not the defaults.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecretPolicy<'r> {
    /// Minimum length in bytes (an empty value is always a violation).
    pub min_len: usize,
    /// Known default / placeholder values that must not be used.
    pub known_defaults: &'r [&'r [u8]],
}

impl<'r> SecretPolicy<'r> {
    /// Creates a secret policy.
    #[must_use]
    pub const fn new(min_len: usize, known_defaults: &'r [&'r [u8]]) -> Self {
        Self {
            min_len,
            known_defaults,
        }
    }
}

impl fmt::Debug for SecretPolicy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretPolicy")
            .field("min_len", &self.min_len)
            .field("known_defaults", &self.known_defaults.len())
            .finish()
    }
}

/// The check a rule applies to the value of its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Check<'r> {
    /// The key must be present.
    Required,
    /// The key must be absent.
    Forbidden,
    /// Value must equal (numeric across `Int`/`UInt`, bytes across `Str`/`Bytes`).
    Equals(ConfigValue<'r>),
    /// Value must not equal.
    NotEquals(ConfigValue<'r>),
    /// `Int`/`UInt` value within `min..=max`.
    IntRange {
        /// Inclusive minimum.
        min: i64,
        /// Inclusive maximum.
        max: i64,
    },
    /// `Str`/`Bytes` value equal to one entry of the set.
    OneOf(&'r [&'r [u8]]),
    /// `Str`/`Bytes` length at least this many bytes.
    MinLength(usize),
    /// `Str`/`Bytes` length at most this many bytes.
    MaxLength(usize),
    /// `Str`/`Bytes` value starts with these bytes.
    Prefix(&'r [u8]),
    /// `Bool` value must be exactly this.
    BoolMust(bool),
    /// Secret quality: non-empty, minimum length, not a known default
    /// (constant-time comparison). The value is never stored or reported.
    Secret(SecretPolicy<'r>),
}

/// What happens when the rule's key is absent (for checks other than
/// `Required` / `Forbidden`, which define absence themselves).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum OnMissing {
    /// Absence is a violation ([`crate::FindingKind::Missing`]). Default.
    #[default]
    Violation,
    /// Absence makes the rule not applicable.
    Ignore,
}

/// One table-driven rule. Build with the `const fn` [`Rule::new`] so rule
/// sets can live in `static` slices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule<'r> {
    id: &'r str,
    severity: Severity,
    key: &'r [u8],
    check: Check<'r>,
    description: &'r str,
    on_missing: OnMissing,
}

impl<'r> Rule<'r> {
    /// Creates a rule with [`OnMissing::Violation`].
    #[must_use]
    pub const fn new(
        id: &'r str,
        severity: Severity,
        key: &'r [u8],
        check: Check<'r>,
        description: &'r str,
    ) -> Self {
        Self {
            id,
            severity,
            key,
            check,
            description,
            on_missing: OnMissing::Violation,
        }
    }

    /// Sets the missing-key behaviour.
    #[must_use]
    pub const fn on_missing(self, on_missing: OnMissing) -> Self {
        Self { on_missing, ..self }
    }

    /// Rule id.
    #[must_use]
    pub const fn id(&self) -> &'r str {
        self.id
    }

    /// Severity of findings from this rule.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Configuration key the rule inspects.
    #[must_use]
    pub const fn key(&self) -> &'r [u8] {
        self.key
    }

    /// The check.
    #[must_use]
    pub const fn check(&self) -> Check<'r> {
        self.check
    }

    /// Human-readable description.
    #[must_use]
    pub const fn description(&self) -> &'r str {
        self.description
    }

    /// Missing-key behaviour.
    #[must_use]
    pub const fn missing_behavior(&self) -> OnMissing {
        self.on_missing
    }
}

/// Validates a rule set: non-empty ids, valid keys, `min <= max` ranges,
/// non-empty `OneOf` sets.
///
/// # Errors
///
/// The first [`RuleError`] found, with the rule's index.
pub fn validate_rules(rules: &[Rule<'_>]) -> Result<(), RuleError> {
    for (index, rule) in rules.iter().enumerate() {
        let kind = if rule.id.is_empty() {
            Some(RuleErrorKind::EmptyId)
        } else if !is_valid_key(rule.key) {
            Some(RuleErrorKind::InvalidKey)
        } else {
            match rule.check {
                Check::IntRange { min, max } if min > max => Some(RuleErrorKind::InvalidRange),
                Check::OneOf(set) if set.is_empty() => Some(RuleErrorKind::EmptySet),
                _ => None,
            }
        };
        if let Some(kind) = kind {
            return Err(RuleError { index, kind });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    static RULES: &[Rule<'static>] = &[
        Rule::new("A", Severity::High, b"KEY_A", Check::BoolMust(true), "a"),
        Rule::new("B", Severity::Low, b"KEY_B", Check::OneOf(&[b"x", b"yy"]), "b")
            .on_missing(OnMissing::Ignore),
    ];

    #[test]
    fn static_rules_validate() {
        assert_eq!(validate_rules(RULES), Ok(()));
        assert_eq!(RULES[1].missing_behavior(), OnMissing::Ignore);
        assert_eq!(RULES[0].missing_behavior(), OnMissing::Violation);
        assert_eq!(RULES[0].key(), b"KEY_A");
    }

    #[test]
    fn invalid_rules_are_reported_with_index() {
        let rules = [
            Rule::new("ok", Severity::Info, b"K", Check::Required, ""),
            Rule::new("r", Severity::Info, b"K", Check::IntRange { min: 5, max: 4 }, ""),
        ];
        assert_eq!(
            validate_rules(&rules),
            Err(RuleError {
                index: 1,
                kind: RuleErrorKind::InvalidRange
            })
        );
        let rules = [Rule::new("", Severity::Info, b"K", Check::Required, "")];
        assert_eq!(validate_rules(&rules).map_err(|e| e.kind), Err(RuleErrorKind::EmptyId));
        let rules = [Rule::new("x", Severity::Info, b"bad key", Check::Required, "")];
        assert_eq!(validate_rules(&rules).map_err(|e| e.kind), Err(RuleErrorKind::InvalidKey));
        let rules = [Rule::new("x", Severity::Info, b"K", Check::OneOf(&[]), "")];
        assert_eq!(validate_rules(&rules).map_err(|e| e.kind), Err(RuleErrorKind::EmptySet));
        // min == max is a valid single-value range.
        let rules = [Rule::new("x", Severity::Info, b"K", Check::IntRange { min: 3, max: 3 }, "")];
        assert_eq!(validate_rules(&rules), Ok(()));
    }

    #[test]
    fn secret_policy_debug_hides_defaults() {
        let defaults: &[&[u8]] = &[b"changeme"];
        let shown = format!("{:?}", SecretPolicy::new(8, defaults));
        assert!(!shown.contains("changeme"));
        assert!(shown.contains("known_defaults: 1"));
    }

    #[test]
    fn severity_order() {
        assert!(Severity::Critical > Severity::High);
        assert_eq!(Severity::Medium.as_str(), "medium");
    }
}
