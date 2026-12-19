use core::fmt;

use crate::Severity;

/// What a rule found. Kinds never carry the configuration value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// Key absent (`Required`, or `OnMissing::Violation`).
    Missing,
    /// Key present although `Forbidden`.
    ForbiddenPresent,
    /// Value type incompatible with the check.
    TypeMismatch,
    /// `Equals` failed.
    NotEqual,
    /// `NotEquals` failed (value equals the forbidden value).
    EqualToForbidden,
    /// `IntRange` failed.
    OutOfRange,
    /// `OneOf` failed.
    NotInSet,
    /// `MinLength` failed.
    TooShort,
    /// `MaxLength` failed.
    TooLong,
    /// `Prefix` failed.
    PrefixMismatch,
    /// `BoolMust` failed.
    BoolMismatch,
    /// Secret is empty.
    SecretEmpty,
    /// Secret shorter than the policy minimum.
    SecretTooShort,
    /// Secret equals a known default value.
    SecretKnownDefault,
}

impl FindingKind {
    /// Stable snake_case name used in exports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::ForbiddenPresent => "forbidden_present",
            Self::TypeMismatch => "type_mismatch",
            Self::NotEqual => "not_equal",
            Self::EqualToForbidden => "equal_to_forbidden",
            Self::OutOfRange => "out_of_range",
            Self::NotInSet => "not_in_set",
            Self::TooShort => "too_short",
            Self::TooLong => "too_long",
            Self::PrefixMismatch => "prefix_mismatch",
            Self::BoolMismatch => "bool_mismatch",
            Self::SecretEmpty => "secret_empty",
            Self::SecretTooShort => "secret_too_short",
            Self::SecretKnownDefault => "secret_known_default",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A finding. Evidence is the rule id and the rule's key only; it borrows
/// rule data (`'r`), never configuration data, so it cannot leak values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding<'r> {
    /// Id of the rule that produced the finding.
    pub rule_id: &'r str,
    /// Rule severity.
    pub severity: Severity,
    /// The rule's key.
    pub key: &'r [u8],
    /// What was found.
    pub kind: FindingKind,
}

impl<'r> Finding<'r> {
    const PLACEHOLDER: Self = Self {
        rule_id: "",
        severity: Severity::Info,
        key: b"",
        kind: FindingKind::Missing,
    };

    /// Creates a finding.
    #[must_use]
    pub const fn new(rule_id: &'r str, severity: Severity, key: &'r [u8], kind: FindingKind) -> Self {
        Self {
            rule_id,
            severity,
            key,
            kind,
        }
    }
}

/// Destination for findings (adapter seam: buffer, UART writer, counter...).
pub trait FindingSink<'r> {
    /// Records one finding. Sinks must not panic when full; they drop and count.
    fn record(&mut self, finding: Finding<'r>);
}

/// Fixed-capacity finding buffer; findings beyond `N` are counted in
/// [`FindingBuffer::dropped`].
///
/// RAM estimate: `N * size_of::<Finding>()` (≈ 24 bytes on 32-bit) + 2 words.
#[derive(Clone)]
pub struct FindingBuffer<'r, const N: usize> {
    items: [Finding<'r>; N],
    len: usize,
    dropped: usize,
}

impl<'r, const N: usize> FindingBuffer<'r, N> {
    /// Empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [Finding::PLACEHOLDER; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Stored findings in order.
    #[must_use]
    pub fn as_slice(&self) -> &[Finding<'r>] {
        self.items.get(..self.len).unwrap_or(&[])
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings dropped because the buffer was full (saturating).
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// Highest severity among stored findings.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.as_slice().iter().map(|f| f.severity).max()
    }

    /// Removes all findings and resets the drop counter.
    pub fn clear(&mut self) {
        self.len = 0;
        self.dropped = 0;
    }
}

impl<const N: usize> Default for FindingBuffer<'_, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for FindingBuffer<'_, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FindingBuffer")
            .field("findings", &self.as_slice())
            .field("dropped", &self.dropped)
            .finish()
    }
}

impl<'r, const N: usize> FindingSink<'r> for FindingBuffer<'r, N> {
    fn record(&mut self, finding: Finding<'r>) {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = finding;
                self.len += 1;
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffer_bounds() {
        let mut b: FindingBuffer<'static, 1> = FindingBuffer::new();
        b.record(Finding::new("a", Severity::Low, b"K", FindingKind::Missing));
        b.record(Finding::new("b", Severity::High, b"K", FindingKind::TooLong));
        assert_eq!(b.len(), 1);
        assert_eq!(b.dropped(), 1);
        assert_eq!(b.as_slice()[0].rule_id, "a");
        assert_eq!(b.max_severity(), Some(Severity::Low));
        b.clear();
        assert!(b.is_empty());
        assert_eq!(b.max_severity(), None);

        let mut zero: FindingBuffer<'static, 0> = FindingBuffer::new();
        zero.record(Finding::new("a", Severity::Low, b"K", FindingKind::Missing));
        assert_eq!(zero.dropped(), 1);
        assert!(zero.as_slice().is_empty());
    }

    #[test]
    fn kind_names_are_stable() {
        assert_eq!(FindingKind::SecretKnownDefault.as_str(), "secret_known_default");
        assert_eq!(FindingKind::Missing.as_str(), "missing");
    }
}
