//! Caller policy: which findings to report and at which severity.

use core::fmt;

use crate::DEFAULT_MAX_ELEMENTS;

/// Finding severity, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Informational.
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

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        })
    }
}

/// Explicit caller policy for [`assess`](fn@crate::assess).
///
/// Each field gives the severity of one finding kind; `None` suppresses the
/// finding. The defaults returned by [`SecurityPolicy::recommended`] are
/// this crate's opinion, not a requirement of any standard; adjust them to
/// your assessment methodology.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SecurityPolicy {
    /// No encryption advertised. Default `High`.
    pub open_network: Option<Severity>,
    /// Open BSS with an OWE transition companion. Default `Info`.
    pub open_owe_transition: Option<Severity>,
    /// WEP implied by the Privacy bit, or a WEP cipher suite. Default
    /// `Critical`.
    pub wep: Option<Severity>,
    /// Pre-RSN WPA element advertised (alone or alongside RSN). Default
    /// `High`.
    pub wpa1: Option<Severity>,
    /// TKIP cipher suite advertised anywhere. Default `High`.
    pub tkip: Option<Severity>,
    /// TKIP alongside CCMP/GCMP (mixed mode). Default `Medium`.
    pub mixed_tkip_ccmp: Option<Severity>,
    /// WPA2 or WPA3-transition RSN without MFPC (no PMF). Default `Medium`.
    pub pmf_not_capable: Option<Severity>,
    /// WPA3-only or OWE profile without MFPR. Default `High`.
    pub wpa3_pmf_not_required: Option<Severity>,
    /// WPA3 transition mode with PMF optional (MFPC set, MFPR clear),
    /// permitting WPA2 clients without PMF. Default `Low`.
    pub wpa3_transition_pmf_optional: Option<Severity>,
    /// MFPR set while MFPC clear (contradictory). Default `Medium`.
    pub invalid_mfp_bits: Option<Severity>,
    /// Unrecognised AKM selector. Default `Low`.
    pub unknown_akm: Option<Severity>,
    /// Unrecognised cipher selector. Default `Low`.
    pub unknown_cipher: Option<Severity>,
    /// RSN/WPA advertised while the Privacy bit is clear. Default `Low`.
    pub privacy_bit_inconsistent: Option<Severity>,
    /// Malformed, duplicated or truncated security elements / IE region,
    /// empty suite lists, budget exhaustion. Default `Medium`.
    pub malformed: Option<Severity>,
    /// More suites declared than [`MAX_LISTED_SUITES`](crate::MAX_LISTED_SUITES)
    /// can store (all were still inspected). Default `Info`.
    pub capacity_overflow: Option<Severity>,
    /// Maximum number of elements walked in the IE region. Default 256.
    pub max_elements: u16,
}

impl SecurityPolicy {
    /// This crate's recommended defaults (see field docs).
    #[must_use]
    pub const fn recommended() -> Self {
        Self {
            open_network: Some(Severity::High),
            open_owe_transition: Some(Severity::Info),
            wep: Some(Severity::Critical),
            wpa1: Some(Severity::High),
            tkip: Some(Severity::High),
            mixed_tkip_ccmp: Some(Severity::Medium),
            pmf_not_capable: Some(Severity::Medium),
            wpa3_pmf_not_required: Some(Severity::High),
            wpa3_transition_pmf_optional: Some(Severity::Low),
            invalid_mfp_bits: Some(Severity::Medium),
            unknown_akm: Some(Severity::Low),
            unknown_cipher: Some(Severity::Low),
            privacy_bit_inconsistent: Some(Severity::Low),
            malformed: Some(Severity::Medium),
            capacity_overflow: Some(Severity::Info),
            max_elements: DEFAULT_MAX_ELEMENTS,
        }
    }
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self::recommended()
    }
}
