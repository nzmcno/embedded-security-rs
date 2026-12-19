//! Caller-supplied audit context and security review policy.

use crate::class::{ClassPattern, ClassTriple};
use crate::speed::Speed;

/// Security review policy. All review findings are advisory: they describe a
/// configuration that deserves a human look, not proof of malicious intent.
///
/// An interface whose class triple matches an entry of
/// [`expected_classes`](Self::expected_classes) is "expected": it does not
/// trigger the vendor-specific, DFU or keyboard-combination findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Policy<'a> {
    /// Allowlist of expected class triples. Empty: no
    /// [`InterfaceNotAllowlisted`](crate::FindingKind::InterfaceNotAllowlisted)
    /// findings are produced.
    pub expected_classes: &'a [ClassPattern],
    /// Interface numbers known (e.g. from HID report descriptor analysis) to
    /// carry a keyboard application collection, in addition to HID boot
    /// keyboards (3/1/1) which are detected automatically.
    pub keyboard_interfaces: &'a [u8],
    /// Report vendor-specific (0xFF) interfaces and devices that are not expected.
    pub review_vendor_specific: bool,
    /// Report DFU (0xFE/0x01) interfaces that are not expected.
    pub review_dfu: bool,
    /// Report keyboard + mass storage/CDC combinations that are not fully expected.
    pub review_keyboard_composite: bool,
    /// Report interface class codes unassigned in the known USB-IF table.
    pub report_unassigned_class: bool,
}

impl<'a> Policy<'a> {
    /// Default policy: every review check enabled, no allowlist.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            expected_classes: &[],
            keyboard_interfaces: &[],
            review_vendor_specific: true,
            review_dfu: true,
            review_keyboard_composite: true,
            report_unassigned_class: true,
        }
    }

    /// Set the expected-class allowlist.
    #[must_use]
    pub fn with_expected_classes(mut self, expected: &'a [ClassPattern]) -> Self {
        self.expected_classes = expected;
        self
    }

    /// Set interface numbers known to expose a keyboard.
    #[must_use]
    pub fn with_keyboard_interfaces(mut self, interfaces: &'a [u8]) -> Self {
        self.keyboard_interfaces = interfaces;
        self
    }

    /// `true` if `triple` matches an allowlist entry.
    #[must_use]
    pub fn is_expected(&self, triple: ClassTriple) -> bool {
        self.expected_classes.iter().any(|p| p.matches(triple))
    }
}

impl Default for Policy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Everything the audit needs besides the descriptor bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuditConfig<'a> {
    /// Bus speed at which the descriptors were read; `None` skips
    /// speed-dependent checks.
    pub speed: Option<Speed>,
    /// Highest valid string descriptor index, if the caller knows it (e.g. it
    /// probed indices until the device stalled). `None` skips string-index
    /// checks.
    pub max_string_index: Option<u8>,
    /// Security review policy.
    pub policy: Policy<'a>,
}

impl<'a> AuditConfig<'a> {
    /// No speed, no string count, default [`Policy`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            speed: None,
            max_string_index: None,
            policy: Policy::new(),
        }
    }

    /// Set the bus speed.
    #[must_use]
    pub fn with_speed(mut self, speed: Speed) -> Self {
        self.speed = Some(speed);
        self
    }

    /// Set the highest valid string index.
    #[must_use]
    pub fn with_max_string_index(mut self, max: u8) -> Self {
        self.max_string_index = Some(max);
        self
    }

    /// Replace the policy.
    #[must_use]
    pub fn with_policy(mut self, policy: Policy<'a>) -> Self {
        self.policy = policy;
        self
    }
}

impl Default for AuditConfig<'_> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_enables_reviews_without_allowlist() {
        let p = Policy::default();
        assert!(p.review_dfu && p.review_vendor_specific && p.review_keyboard_composite);
        assert!(p.expected_classes.is_empty());
        assert!(!p.is_expected(ClassTriple::new(3, 1, 1)));
    }

    #[test]
    fn allowlist_matches() {
        let list = [ClassPattern::exact(3, 1, 1), ClassPattern::class(8)];
        let p = Policy::new().with_expected_classes(&list);
        assert!(p.is_expected(ClassTriple::new(3, 1, 1)));
        assert!(p.is_expected(ClassTriple::new(8, 6, 0x50)));
        assert!(!p.is_expected(ClassTriple::new(3, 0, 0)));
    }

    #[test]
    fn config_builders() {
        let c = AuditConfig::new()
            .with_speed(Speed::High)
            .with_max_string_index(3);
        assert_eq!(c.speed, Some(Speed::High));
        assert_eq!(c.max_string_index, Some(3));
    }
}
