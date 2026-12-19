//! End-to-end assessment of a Capability Information value plus IE region.

use core::fmt;

use crate::error::ParseError;
use crate::policy::{SecurityPolicy, Severity};
use crate::profile::{classify, SecurityProfile};
use crate::rsn::{parse_rsne, Rsne};
use crate::suite::{AkmSet, CipherSet, SuiteList};
use crate::wpa::{is_wpa_vendor_body, parse_wpa_ie, WpaIe};

/// Privacy subfield of the Capability Information field (bit 4; IEEE
/// 802.11-2020 clause 9.4.1.4).
pub const PRIVACY_BIT: u16 = 1 << 4;

/// Default element budget for walking the IE region.
pub const DEFAULT_MAX_ELEMENTS: u16 = 256;

/// Element ID of the RSN element.
const RSN_ELEMENT_ID: u8 = 48;
/// Element ID of the Vendor Specific element.
const VENDOR_ELEMENT_ID: u8 = 221;
/// Wi-Fi Alliance OUI 50-6F-9A with OUI type 0x1C: OWE Transition Mode
/// element (Wi-Fi Alliance OWE specification; verify).
const OWE_TRANSITION_PREFIX: [u8; 4] = [0x50, 0x6f, 0x9a, 0x1c];

/// Which security element a finding refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecurityElement {
    /// RSN element (ID 48).
    Rsn,
    /// WPA vendor element (ID 221, 00-50-F2 type 1).
    Wpa,
}

impl fmt::Display for SecurityElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Rsn => "RSN element",
            Self::Wpa => "WPA element",
        })
    }
}

/// Which suite list a finding refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SuiteField {
    /// Pairwise (RSN) / unicast (WPA) cipher list.
    Pairwise,
    /// AKM list.
    Akm,
}

impl fmt::Display for SuiteField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pairwise => "pairwise cipher list",
            Self::Akm => "AKM list",
        })
    }
}

/// What a security finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// No encryption advertised.
    OpenNetwork,
    /// Open BSS advertising an OWE transition companion.
    OpenOweTransition,
    /// Privacy bit without RSN/WPA: static WEP implied.
    WepImplied,
    /// A WEP-40 / WEP-104 cipher suite is advertised.
    WepCipherSuite,
    /// A pre-RSN WPA element is advertised.
    Wpa1Advertised,
    /// TKIP is advertised as a group, pairwise or unicast cipher.
    TkipCipherSuite,
    /// TKIP is advertised together with CCMP/GCMP.
    MixedTkipCcmp,
    /// RSN profile without Management Frame Protection capability.
    PmfNotCapable,
    /// WPA3-only / OWE profile with MFPR clear.
    Wpa3PmfNotRequired,
    /// WPA3 transition mode with PMF optional.
    Wpa3TransitionPmfOptional,
    /// MFPR set while MFPC is clear.
    InvalidMfpBits,
    /// Unrecognised AKM selector advertised.
    UnknownAkm,
    /// Unrecognised cipher selector advertised.
    UnknownCipher,
    /// RSN or WPA advertised while the Privacy bit is clear.
    PrivacyBitInconsistent,
    /// A security element failed to parse.
    MalformedElement {
        /// Element concerned.
        element: SecurityElement,
        /// Parse error.
        error: ParseError,
    },
    /// A security element appeared more than once (the first was used).
    DuplicateElement {
        /// Element concerned.
        element: SecurityElement,
    },
    /// A suite list declared zero suites.
    EmptySuiteList {
        /// Element concerned.
        element: SecurityElement,
        /// List concerned.
        field: SuiteField,
    },
    /// A suite list declared more suites than can be stored; every suite was
    /// still inspected.
    SuiteListOverflow {
        /// Element concerned.
        element: SecurityElement,
        /// List concerned.
        field: SuiteField,
        /// Declared count.
        declared: u16,
    },
    /// The IE region ended inside an element; elements after that point
    /// were not seen.
    IeRegionTruncated,
    /// The element budget was exhausted before the end of the IE region.
    ElementBudgetExhausted,
}

impl FindingKind {
    /// Severity assigned by `policy`, or `None` if suppressed.
    #[must_use]
    pub const fn severity_under(self, policy: &SecurityPolicy) -> Option<Severity> {
        match self {
            Self::OpenNetwork => policy.open_network,
            Self::OpenOweTransition => policy.open_owe_transition,
            Self::WepImplied | Self::WepCipherSuite => policy.wep,
            Self::Wpa1Advertised => policy.wpa1,
            Self::TkipCipherSuite => policy.tkip,
            Self::MixedTkipCcmp => policy.mixed_tkip_ccmp,
            Self::PmfNotCapable => policy.pmf_not_capable,
            Self::Wpa3PmfNotRequired => policy.wpa3_pmf_not_required,
            Self::Wpa3TransitionPmfOptional => policy.wpa3_transition_pmf_optional,
            Self::InvalidMfpBits => policy.invalid_mfp_bits,
            Self::UnknownAkm => policy.unknown_akm,
            Self::UnknownCipher => policy.unknown_cipher,
            Self::PrivacyBitInconsistent => policy.privacy_bit_inconsistent,
            Self::MalformedElement { .. }
            | Self::DuplicateElement { .. }
            | Self::EmptySuiteList { .. }
            | Self::IeRegionTruncated
            | Self::ElementBudgetExhausted => policy.malformed,
            Self::SuiteListOverflow { .. } => policy.capacity_overflow,
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenNetwork => f.write_str("no encryption advertised (open network)"),
            Self::OpenOweTransition => {
                f.write_str("open network advertising an OWE transition companion")
            }
            Self::WepImplied => f.write_str("Privacy bit without RSN/WPA: WEP implied"),
            Self::WepCipherSuite => f.write_str("WEP cipher suite advertised"),
            Self::Wpa1Advertised => f.write_str("legacy WPA (pre-RSN) element advertised"),
            Self::TkipCipherSuite => f.write_str("TKIP cipher suite advertised"),
            Self::MixedTkipCcmp => f.write_str("TKIP advertised alongside CCMP/GCMP"),
            Self::PmfNotCapable => {
                f.write_str("management frame protection not supported (MFPC clear)")
            }
            Self::Wpa3PmfNotRequired => {
                f.write_str("WPA3/OWE profile without required management frame protection")
            }
            Self::Wpa3TransitionPmfOptional => f.write_str(
                "WPA3 transition mode: management frame protection optional for legacy clients",
            ),
            Self::InvalidMfpBits => f.write_str("MFPR set while MFPC clear"),
            Self::UnknownAkm => f.write_str("unrecognised AKM suite advertised"),
            Self::UnknownCipher => f.write_str("unrecognised cipher suite advertised"),
            Self::PrivacyBitInconsistent => {
                f.write_str("RSN/WPA advertised while the Privacy bit is clear")
            }
            Self::MalformedElement { element, error } => write!(f, "malformed {element}: {error}"),
            Self::DuplicateElement { element } => write!(f, "duplicate {element}"),
            Self::EmptySuiteList { element, field } => write!(f, "{element}: empty {field}"),
            Self::SuiteListOverflow {
                element,
                field,
                declared,
            } => write!(
                f,
                "{element}: {field} declares {declared} suites, more than are stored"
            ),
            Self::IeRegionTruncated => f.write_str("IE region truncated inside an element"),
            Self::ElementBudgetExhausted => {
                f.write_str("element budget exhausted before end of IE region")
            }
        }
    }
}

/// One security finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// What was found.
    pub kind: FindingKind,
    /// Severity assigned by the policy.
    pub severity: Severity,
}

impl Finding {
    const PLACEHOLDER: Self = Self {
        kind: FindingKind::OpenNetwork,
        severity: Severity::Info,
    };
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.severity, self.kind)
    }
}

/// Result of [`assess`]: profile, parsed elements and up to `N` findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assessment<const N: usize> {
    profile: SecurityProfile,
    rsne: Option<Rsne>,
    wpa: Option<WpaIe>,
    privacy: bool,
    owe_transition: bool,
    findings: [Finding; N],
    len: usize,
    total: u16,
    dropped: u16,
    highest: Option<Severity>,
}

impl<const N: usize> Assessment<N> {
    fn new(privacy: bool) -> Self {
        Self {
            profile: SecurityProfile::Indeterminate,
            rsne: None,
            wpa: None,
            privacy,
            owe_transition: false,
            findings: [Finding::PLACEHOLDER; N],
            len: 0,
            total: 0,
            dropped: 0,
            highest: None,
        }
    }

    fn push(&mut self, kind: FindingKind, policy: &SecurityPolicy) {
        let Some(severity) = kind.severity_under(policy) else {
            return;
        };
        self.total = self.total.saturating_add(1);
        self.highest = match self.highest {
            Some(h) if h >= severity => Some(h),
            _ => Some(severity),
        };
        if let Some(slot) = self.findings.get_mut(self.len) {
            *slot = Finding { kind, severity };
            self.len = self.len.saturating_add(1);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// Classified profile.
    #[must_use]
    pub const fn profile(&self) -> SecurityProfile {
        self.profile
    }

    /// Parsed RSN element (first occurrence), if present and well formed.
    #[must_use]
    pub const fn rsne(&self) -> Option<&Rsne> {
        self.rsne.as_ref()
    }

    /// Parsed WPA element (first occurrence), if present and well formed.
    #[must_use]
    pub const fn wpa(&self) -> Option<&WpaIe> {
        self.wpa.as_ref()
    }

    /// Capability Information Privacy bit.
    #[must_use]
    pub const fn privacy(&self) -> bool {
        self.privacy
    }

    /// Whether an OWE Transition Mode vendor element was seen.
    #[must_use]
    pub const fn owe_transition_advertised(&self) -> bool {
        self.owe_transition
    }

    /// Stored findings in emission order.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        self.findings.get(..self.len).unwrap_or(&[])
    }

    /// Findings emitted (stored + dropped, saturating).
    #[must_use]
    pub const fn finding_count(&self) -> u16 {
        self.total
    }

    /// Findings that did not fit into capacity `N`.
    #[must_use]
    pub const fn dropped(&self) -> u16 {
        self.dropped
    }

    /// Highest severity emitted, if any.
    #[must_use]
    pub const fn highest_severity(&self) -> Option<Severity> {
        self.highest
    }

    /// Whether a finding of exactly this kind was stored.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> bool {
        self.findings().iter().any(|f| f.kind == kind)
    }
}

/// Security-relevant elements located in an IE region.
struct Located<'a> {
    rsn: Option<&'a [u8]>,
    wpa: Option<&'a [u8]>,
    rsn_duplicate: bool,
    wpa_duplicate: bool,
    owe_transition: bool,
    truncated: bool,
    budget_exhausted: bool,
}

/// Bounded TLV walk: work is limited by `ies.len()` and `max_elements`.
fn locate(ies: &[u8], max_elements: u16) -> Located<'_> {
    let mut found = Located {
        rsn: None,
        wpa: None,
        rsn_duplicate: false,
        wpa_duplicate: false,
        owe_transition: false,
        truncated: false,
        budget_exhausted: false,
    };
    let mut rest = ies;
    let mut count: u16 = 0;
    while let Some((&id, after_id)) = rest.split_first() {
        if count >= max_elements {
            found.budget_exhausted = true;
            break;
        }
        let Some((&len, after_len)) = after_id.split_first() else {
            found.truncated = true;
            break;
        };
        let Some((body, tail)) = after_len.split_at_checked(usize::from(len)) else {
            found.truncated = true;
            break;
        };
        rest = tail;
        count = count.saturating_add(1);
        match id {
            RSN_ELEMENT_ID => {
                if found.rsn.is_none() {
                    found.rsn = Some(body);
                } else {
                    found.rsn_duplicate = true;
                }
            }
            VENDOR_ELEMENT_ID => {
                if is_wpa_vendor_body(body) {
                    if found.wpa.is_none() {
                        found.wpa = Some(body);
                    } else {
                        found.wpa_duplicate = true;
                    }
                } else if body.starts_with(&OWE_TRANSITION_PREFIX) {
                    found.owe_transition = true;
                }
            }
            _ => {}
        }
    }
    found
}

fn list_findings<T: Copy, const N: usize>(
    out: &mut Assessment<N>,
    policy: &SecurityPolicy,
    element: SecurityElement,
    field: SuiteField,
    list: Option<&SuiteList<T>>,
) {
    let Some(list) = list else {
        return;
    };
    if list.declared_count() == 0 {
        out.push(FindingKind::EmptySuiteList { element, field }, policy);
    }
    if list.overflowed() {
        out.push(
            FindingKind::SuiteListOverflow {
                element,
                field,
                declared: list.declared_count(),
            },
            policy,
        );
    }
}

/// Assesses the security configuration advertised by one AP.
///
/// `capability_info` is the Capability Information field as a host integer
/// (decode the two wire octets with `u16::from_le_bytes`). `ies` is the IE
/// region of the Beacon / Probe Response body. Never fails and never
/// allocates; findings beyond `N` are counted in
/// [`Assessment::dropped`].
///
/// Each distinct [`FindingKind`] value is emitted at most once.
#[must_use]
pub fn assess<const N: usize>(
    capability_info: u16,
    ies: &[u8],
    policy: &SecurityPolicy,
) -> Assessment<N> {
    let privacy = capability_info & PRIVACY_BIT != 0;
    let mut out = Assessment::<N>::new(privacy);

    let located = locate(ies, policy.max_elements);
    out.owe_transition = located.owe_transition;
    if located.truncated {
        out.push(FindingKind::IeRegionTruncated, policy);
    }
    if located.budget_exhausted {
        out.push(FindingKind::ElementBudgetExhausted, policy);
    }
    if located.rsn_duplicate {
        out.push(
            FindingKind::DuplicateElement {
                element: SecurityElement::Rsn,
            },
            policy,
        );
    }
    if located.wpa_duplicate {
        out.push(
            FindingKind::DuplicateElement {
                element: SecurityElement::Wpa,
            },
            policy,
        );
    }

    let mut rsn_malformed = false;
    if let Some(body) = located.rsn {
        match parse_rsne(body) {
            Ok(rsne) => out.rsne = Some(rsne),
            Err(error) => {
                rsn_malformed = true;
                out.push(
                    FindingKind::MalformedElement {
                        element: SecurityElement::Rsn,
                        error,
                    },
                    policy,
                );
            }
        }
    }
    let mut wpa_malformed = false;
    if let Some(body) = located.wpa {
        match parse_wpa_ie(body) {
            Ok(wpa) => out.wpa = Some(wpa),
            Err(error) => {
                wpa_malformed = true;
                out.push(
                    FindingKind::MalformedElement {
                        element: SecurityElement::Wpa,
                        error,
                    },
                    policy,
                );
            }
        }
    }

    let rsne = out.rsne;
    let wpa = out.wpa;
    out.profile = if rsn_malformed || (rsne.is_none() && wpa_malformed) {
        SecurityProfile::Indeterminate
    } else {
        classify(rsne.as_ref(), wpa.as_ref(), privacy, located.owe_transition)
    };

    evaluate(&mut out, rsne.as_ref(), wpa.as_ref(), privacy, policy);
    out
}

fn evaluate<const N: usize>(
    out: &mut Assessment<N>,
    rsne: Option<&Rsne>,
    wpa: Option<&WpaIe>,
    privacy: bool,
    policy: &SecurityPolicy,
) {
    match out.profile {
        SecurityProfile::Open => out.push(FindingKind::OpenNetwork, policy),
        SecurityProfile::OpenOweTransition => out.push(FindingKind::OpenOweTransition, policy),
        SecurityProfile::WepImplied => out.push(FindingKind::WepImplied, policy),
        _ => {}
    }
    if wpa.is_some() {
        out.push(FindingKind::Wpa1Advertised, policy);
    }
    if (rsne.is_some() || wpa.is_some()) && !privacy {
        out.push(FindingKind::PrivacyBitInconsistent, policy);
    }

    // Union of every advertised cipher and AKM across both elements.
    let mut ciphers = CipherSet::EMPTY;
    let mut akms = AkmSet::EMPTY;
    if let Some(r) = rsne {
        ciphers = ciphers
            .union(r.effective_pairwise_set())
            .with(r.effective_group_cipher());
        if let Some(g) = r.group_management_cipher {
            ciphers = ciphers.with(g);
        }
        akms = akms.union(r.effective_akm_set());
        list_findings(
            out,
            policy,
            SecurityElement::Rsn,
            SuiteField::Pairwise,
            r.pairwise_ciphers.as_ref(),
        );
        list_findings(
            out,
            policy,
            SecurityElement::Rsn,
            SuiteField::Akm,
            r.akm_suites.as_ref(),
        );
    }
    if let Some(w) = wpa {
        ciphers = ciphers
            .union(w.effective_unicast_set())
            .with(w.effective_multicast_cipher());
        akms = akms.union(w.effective_akm_set());
        list_findings(
            out,
            policy,
            SecurityElement::Wpa,
            SuiteField::Pairwise,
            w.unicast_ciphers.as_ref(),
        );
        list_findings(
            out,
            policy,
            SecurityElement::Wpa,
            SuiteField::Akm,
            w.akm_suites.as_ref(),
        );
    }
    if ciphers.any_wep() {
        out.push(FindingKind::WepCipherSuite, policy);
    }
    if ciphers.any_tkip() {
        out.push(FindingKind::TkipCipherSuite, policy);
        if ciphers.any_ccmp_or_gcmp() {
            out.push(FindingKind::MixedTkipCcmp, policy);
        }
    }
    if ciphers.has_unknown() {
        out.push(FindingKind::UnknownCipher, policy);
    }
    if akms.has_unknown() {
        out.push(FindingKind::UnknownAkm, policy);
    }

    // Management frame protection, judged on the RSN element only.
    let Some(r) = rsne else {
        return;
    };
    let caps = r.effective_capabilities();
    if caps.mfp_required() && !caps.mfp_capable() {
        out.push(FindingKind::InvalidMfpBits, policy);
    }
    match out.profile {
        SecurityProfile::Wpa2Personal | SecurityProfile::Wpa2Enterprise => {
            if !caps.mfp_capable() {
                out.push(FindingKind::PmfNotCapable, policy);
            }
        }
        SecurityProfile::Wpa3Personal
        | SecurityProfile::Wpa3Enterprise
        | SecurityProfile::Wpa3Enterprise192
        | SecurityProfile::Owe => {
            if !caps.mfp_required() {
                out.push(FindingKind::Wpa3PmfNotRequired, policy);
            }
        }
        SecurityProfile::Wpa3PersonalTransition | SecurityProfile::Wpa3EnterpriseTransition => {
            if !caps.mfp_capable() {
                out.push(FindingKind::PmfNotCapable, policy);
            } else if !caps.mfp_required() {
                out.push(FindingKind::Wpa3TransitionPmfOptional, policy);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locate_handles_truncation_and_budget() {
        let l = locate(&[0x30, 0x05, 0x01], 16);
        assert!(l.truncated);
        assert!(l.rsn.is_none());
        let l = locate(&[0x00], 16);
        assert!(l.truncated);
        let l = locate(&[0x00, 0x00, 0x00, 0x00], 1);
        assert!(l.budget_exhausted);
        let l = locate(&[0x00, 0x00, 0x00, 0x00], 2);
        assert!(!l.budget_exhausted && !l.truncated);
        let l = locate(&[], 0);
        assert!(!l.budget_exhausted && !l.truncated);
    }

    #[test]
    fn locate_finds_first_and_flags_duplicates() {
        let ies = [
            0x30, 0x02, 0x01, 0x00, // RSN
            0x30, 0x02, 0x02, 0x00, // RSN again
            0xdd, 0x04, 0x50, 0x6f, 0x9a, 0x1c, // OWE transition
            0xdd, 0x03, 0x02, 0x00, 0x00, // other vendor (synthetic OUI)
        ];
        let l = locate(&ies, 16);
        assert_eq!(l.rsn, Some(&[0x01, 0x00][..]));
        assert!(l.rsn_duplicate);
        assert!(l.owe_transition);
        assert!(l.wpa.is_none());
    }

    #[test]
    fn suppressed_findings_are_not_counted() {
        let mut policy = SecurityPolicy::recommended();
        policy.open_network = None;
        let a = assess::<4>(0, &[], &policy);
        assert_eq!(a.profile(), SecurityProfile::Open);
        assert_eq!(a.finding_count(), 0);
        assert_eq!(a.highest_severity(), None);
    }

    #[test]
    fn capacity_zero_counts_dropped() {
        let a = assess::<0>(0, &[], &SecurityPolicy::recommended());
        assert!(a.findings().is_empty());
        assert_eq!(a.dropped(), 1);
        assert_eq!(a.finding_count(), 1);
    }

    #[test]
    fn display() {
        use std::string::ToString;
        let f = Finding {
            kind: FindingKind::MalformedElement {
                element: SecurityElement::Rsn,
                error: ParseError::UnsupportedVersion { version: 2 },
            },
            severity: Severity::Medium,
        };
        assert_eq!(
            f.to_string(),
            "medium: malformed RSN element: unsupported version 2"
        );
    }
}
