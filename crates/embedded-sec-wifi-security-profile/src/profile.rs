//! Classification of advertised security into a familiar profile.
//!
//! Profile names follow Wi-Fi Alliance terminology, but the classification
//! is derived only from what the AP advertises (AKM suites, PMF bits, WPA
//! element, Privacy bit). It does not imply certification and cannot prove
//! what the AP enforces. Transition-mode rules are a paraphrase of the
//! Wi-Fi Alliance WPA3 Specification's descriptions of WPA3-Personal and
//! WPA3-Enterprise transition modes (PSK alongside SAE, or 802.1X alongside
//! 802.1X-SHA256, with PMF capable but not required); verify against the
//! current specification version.

use core::fmt;

use crate::rsn::Rsne;
use crate::suite::AkmSuite;
use crate::wpa::WpaIe;

/// Advertised security profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecurityProfile {
    /// No Privacy bit, no RSN, no WPA element.
    Open,
    /// Open BSS that advertises an OWE Transition Mode element (a companion
    /// OWE BSS exists).
    OpenOweTransition,
    /// RSN with the OWE AKM only.
    Owe,
    /// Privacy bit set without RSN or WPA element: static WEP implied.
    WepImplied,
    /// WPA element (no RSN) with a PSK AKM.
    Wpa1Personal,
    /// WPA element (no RSN) with an IEEE 802.1X AKM.
    Wpa1Enterprise,
    /// WPA element (no RSN) with no recognised AKM.
    Wpa1Other,
    /// RSN with PSK-family AKM(s), no SAE.
    Wpa2Personal,
    /// RSN with IEEE 802.1X / FILS AKM(s), not meeting a WPA3 rule.
    Wpa2Enterprise,
    /// RSN with SAE-family AKM(s) and no PSK-family AKM.
    Wpa3Personal,
    /// RSN with both SAE-family and PSK-family AKMs.
    Wpa3PersonalTransition,
    /// RSN with 802.1X-SHA256 (00-0F-AC:5) and MFPR set.
    Wpa3Enterprise,
    /// RSN with 802.1X-SHA256 plus 802.1X or FT-802.1X, MFPC set, MFPR clear.
    Wpa3EnterpriseTransition,
    /// RSN with the Suite B 192-bit AKM (00-0F-AC:12).
    Wpa3Enterprise192,
    /// RSN whose AKMs fit none of the above (e.g. only unknown or vendor
    /// AKMs).
    RsnOther,
    /// Security elements present but malformed; no profile can be stated.
    Indeterminate,
}

impl SecurityProfile {
    /// Short human-readable name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::OpenOweTransition => "Open (OWE transition)",
            Self::Owe => "OWE",
            Self::WepImplied => "WEP (implied)",
            Self::Wpa1Personal => "WPA-Personal",
            Self::Wpa1Enterprise => "WPA-Enterprise",
            Self::Wpa1Other => "WPA (other AKM)",
            Self::Wpa2Personal => "WPA2-Personal",
            Self::Wpa2Enterprise => "WPA2-Enterprise",
            Self::Wpa3Personal => "WPA3-Personal",
            Self::Wpa3PersonalTransition => "WPA3-Personal transition",
            Self::Wpa3Enterprise => "WPA3-Enterprise",
            Self::Wpa3EnterpriseTransition => "WPA3-Enterprise transition",
            Self::Wpa3Enterprise192 => "WPA3-Enterprise 192-bit",
            Self::RsnOther => "RSN (other AKM)",
            Self::Indeterminate => "indeterminate",
        }
    }

    /// Whether the profile is one of the WPA3 / OWE profiles (including
    /// transition modes).
    #[must_use]
    pub const fn is_wpa3_family(self) -> bool {
        matches!(
            self,
            Self::Owe
                | Self::Wpa3Personal
                | Self::Wpa3PersonalTransition
                | Self::Wpa3Enterprise
                | Self::Wpa3EnterpriseTransition
                | Self::Wpa3Enterprise192
        )
    }

    /// Whether the profile is a transition mode.
    #[must_use]
    pub const fn is_transition(self) -> bool {
        matches!(
            self,
            Self::OpenOweTransition | Self::Wpa3PersonalTransition | Self::Wpa3EnterpriseTransition
        )
    }
}

impl fmt::Display for SecurityProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Classifies already-parsed security elements.
///
/// `rsne` takes precedence over `wpa` (an AP advertising both is classified
/// by its RSN element; the WPA element is reported separately by
/// [`assess`](fn@crate::assess)). `privacy` is the Capability Information
/// Privacy bit; `owe_transition` is whether an OWE Transition Mode vendor
/// element was seen.
#[must_use]
pub fn classify(
    rsne: Option<&Rsne>,
    wpa: Option<&WpaIe>,
    privacy: bool,
    owe_transition: bool,
) -> SecurityProfile {
    if let Some(rsne) = rsne {
        return classify_rsn(rsne);
    }
    if let Some(wpa) = wpa {
        let akm = wpa.effective_akm_set();
        return if akm.any_psk() {
            SecurityProfile::Wpa1Personal
        } else if akm.any_enterprise() {
            SecurityProfile::Wpa1Enterprise
        } else {
            SecurityProfile::Wpa1Other
        };
    }
    if privacy {
        SecurityProfile::WepImplied
    } else if owe_transition {
        SecurityProfile::OpenOweTransition
    } else {
        SecurityProfile::Open
    }
}

fn classify_rsn(rsne: &Rsne) -> SecurityProfile {
    let akm = rsne.effective_akm_set();
    let caps = rsne.effective_capabilities();

    if akm.contains(AkmSuite::SuiteB192) {
        return SecurityProfile::Wpa3Enterprise192;
    }
    if akm.any_sae() {
        return if akm.any_psk() {
            SecurityProfile::Wpa3PersonalTransition
        } else {
            SecurityProfile::Wpa3Personal
        };
    }
    if akm.any_enterprise() {
        let sha256 = akm.contains(AkmSuite::Ieee8021xSha256);
        let legacy = akm.contains(AkmSuite::Ieee8021x) || akm.contains(AkmSuite::FtIeee8021x);
        return if sha256 && caps.mfp_required() {
            SecurityProfile::Wpa3Enterprise
        } else if sha256 && legacy && caps.mfp_capable() {
            SecurityProfile::Wpa3EnterpriseTransition
        } else {
            SecurityProfile::Wpa2Enterprise
        };
    }
    if akm.any_psk() {
        return SecurityProfile::Wpa2Personal;
    }
    if akm.contains(AkmSuite::Owe) {
        return SecurityProfile::Owe;
    }
    SecurityProfile::RsnOther
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_rsne;

    /// RSNE body with group/pairwise CCMP-128, the given AKM types
    /// (00-0F-AC:t each) and capabilities.
    fn rsne_with(akms: &[u8], caps: u16) -> Rsne {
        let mut v = std::vec::Vec::from([0x01u8, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04]);
        v.extend_from_slice(&u16::try_from(akms.len()).unwrap().to_le_bytes());
        for t in akms {
            v.extend_from_slice(&[0x00, 0x0f, 0xac, *t]);
        }
        v.extend_from_slice(&caps.to_le_bytes());
        parse_rsne(&v).unwrap()
    }

    const MFPC: u16 = 0x0080;
    const MFPR: u16 = 0x0040;

    #[test]
    fn no_elements() {
        assert_eq!(classify(None, None, false, false), SecurityProfile::Open);
        assert_eq!(
            classify(None, None, false, true),
            SecurityProfile::OpenOweTransition
        );
        assert_eq!(classify(None, None, true, false), SecurityProfile::WepImplied);
    }

    #[test]
    fn rsn_profiles() {
        fn c(akms: &[u8], caps: u16) -> SecurityProfile {
            classify(Some(&rsne_with(akms, caps)), None, true, false)
        }
        assert_eq!(c(&[2], 0), SecurityProfile::Wpa2Personal);
        assert_eq!(c(&[2, 6], MFPC), SecurityProfile::Wpa2Personal);
        assert_eq!(c(&[8], MFPC | MFPR), SecurityProfile::Wpa3Personal);
        assert_eq!(c(&[24], MFPC | MFPR), SecurityProfile::Wpa3Personal);
        assert_eq!(c(&[2, 8], MFPC), SecurityProfile::Wpa3PersonalTransition);
        assert_eq!(c(&[1], 0), SecurityProfile::Wpa2Enterprise);
        assert_eq!(c(&[1], MFPC | MFPR), SecurityProfile::Wpa2Enterprise);
        assert_eq!(c(&[5], MFPC | MFPR), SecurityProfile::Wpa3Enterprise);
        assert_eq!(c(&[1, 5], MFPC | MFPR), SecurityProfile::Wpa3Enterprise);
        assert_eq!(c(&[1, 5], MFPC), SecurityProfile::Wpa3EnterpriseTransition);
        assert_eq!(c(&[5], MFPC), SecurityProfile::Wpa2Enterprise);
        assert_eq!(c(&[1, 5], 0), SecurityProfile::Wpa2Enterprise);
        assert_eq!(c(&[12], MFPC | MFPR), SecurityProfile::Wpa3Enterprise192);
        assert_eq!(c(&[18], MFPC | MFPR), SecurityProfile::Owe);
        assert_eq!(c(&[21], 0), SecurityProfile::RsnOther);
        assert_eq!(c(&[], 0), SecurityProfile::RsnOther);
    }

    #[test]
    fn rsn_defaults_to_enterprise_when_akm_absent() {
        let r = parse_rsne(&[0x01, 0x00]).unwrap();
        assert_eq!(
            classify(Some(&r), None, true, false),
            SecurityProfile::Wpa2Enterprise
        );
    }

    #[test]
    fn predicates_and_names() {
        assert!(SecurityProfile::Wpa3PersonalTransition.is_transition());
        assert!(SecurityProfile::Wpa3PersonalTransition.is_wpa3_family());
        assert!(!SecurityProfile::Wpa2Personal.is_wpa3_family());
        use std::string::ToString;
        assert_eq!(SecurityProfile::Wpa2Personal.to_string(), "WPA2-Personal");
    }
}
