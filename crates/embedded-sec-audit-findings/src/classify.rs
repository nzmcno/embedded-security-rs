//! Severity, confidence and category classification.

use core::fmt;

/// Severity of a finding, ordered `Info < Low < Medium < High < Critical`.
///
/// The scale is deliberately fixed (not `#[non_exhaustive]`) so that
/// [`crate::SeverityCounts`] stays exhaustive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum Severity {
    /// Informational observation, no direct risk.
    Info,
    /// Low risk.
    Low,
    /// Medium risk.
    Medium,
    /// High risk.
    High,
    /// Critical risk.
    Critical,
}

impl Severity {
    /// All severities in ascending order.
    pub const ALL: [Self; 5] = [
        Self::Info,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Critical,
    ];

    /// Stable lowercase name used in exports.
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

/// How confident the producing analysis is that the finding is correct.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum Confidence {
    /// Weak signal; may be a false positive.
    Low,
    /// Reasonable evidence.
    Medium,
    /// Directly observed or verified.
    High,
}

impl Confidence {
    /// Stable lowercase name used in exports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Broad category of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum Category {
    /// Insecure or deprecated configuration.
    Configuration,
    /// Weak or deprecated cryptographic parameters.
    Cryptography,
    /// Missing or weak authentication.
    Authentication,
    /// Unintended exposure of a service or data.
    Exposure,
    /// Integrity problems (unsigned, inconsistent, tampered metadata).
    Integrity,
    /// Privacy-relevant observation (trackable identifiers, leaks).
    Privacy,
    /// Availability or robustness concerns.
    Availability,
    /// Inventory observation without a direct risk statement.
    Inventory,
    /// Protocol violation or malformed data.
    Protocol,
    /// Anything else.
    Other,
}

impl Category {
    /// Stable snake_case name used in exports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Cryptography => "cryptography",
            Self::Authentication => "authentication",
            Self::Exposure => "exposure",
            Self::Integrity => "integrity",
            Self::Privacy => "privacy",
            Self::Availability => "availability",
            Self::Inventory => "inventory",
            Self::Protocol => "protocol",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_order() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
        let mut sorted = Severity::ALL;
        sorted.sort_unstable();
        assert_eq!(sorted, Severity::ALL);
    }

    #[test]
    fn confidence_order() {
        assert!(Confidence::Low < Confidence::Medium);
        assert!(Confidence::Medium < Confidence::High);
    }

    #[test]
    fn names_are_stable() {
        assert_eq!(Severity::Critical.as_str(), "critical");
        assert_eq!(Confidence::High.as_str(), "high");
        assert_eq!(Category::Cryptography.as_str(), "cryptography");
        assert_eq!(Category::Other.as_str(), "other");
    }
}
