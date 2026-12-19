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
//!
//! Two kinds of WPA3 rule are applied:
//!
//! - AKM-defined profiles (SAE family, OWE, Suite B 192-bit AKM 12) are
//!   labelled from the AKM alone; missing PMF is then reported by
//!   [`assess`](fn@crate::assess) as a finding rather than changing the label.
//! - WPA3-Enterprise uses AKMs that WPA2-Enterprise also uses, so the PMF
//!   bits and ciphers are part of the label (rule as paraphrased from the
//!   WPA3 Specification sections 3.2 / 3.3 by the Android Open Source
//!   Project's `ScanResultUtil`; see `docs/design.md`):
//!   - `Wpa3Enterprise`: AKM 5 (802.1X-SHA256) present, AKM 1 (802.1X)
//!     absent, MFPC = 1 and MFPR = 1, no WEP/TKIP group or pairwise cipher.
//!   - `Wpa3EnterpriseTransition`: AKM 5 plus AKM 1 or AKM 3 (FT-802.1X),
//!     MFPC = 1, MFPR = 0, no WEP/TKIP.
//!   - Anything else with an 802.1X / FILS AKM, including AKM 1 alone with
//!     MFPR = 1 and AKM 1 + 5 with MFPR = 1, is `Wpa2Enterprise`.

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
    /// RSN with 802.1X-SHA256 (00-0F-AC:5), without 802.1X (00-0F-AC:1),
    /// MFPC and MFPR set, and no WEP/TKIP cipher.
    Wpa3Enterprise,
    /// RSN with 802.1X-SHA256 plus 802.1X or FT-802.1X, MFPC set, MFPR
    /// clear, and no WEP/TKIP cipher.
    Wpa3EnterpriseTransition,
    /// RSN with the Suite B 192-bit AKM (00-0F-AC:12), whatever the PMF bits
    /// (missing PMF is reported as a finding by `assess`).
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
        // WPA3-Enterprise (only / transition) rule; see the module docs and
        // docs/design.md "WPA3-Enterprise labelling".
        let sha256 = akm.contains(AkmSuite::Ieee8021xSha256);
        let sha1 = akm.contains(AkmSuite::Ieee8021x);
        let legacy = sha1 || akm.contains(AkmSuite::FtIeee8021x);
        let ciphers = rsne
            .effective_pairwise_set()
            .with(rsne.effective_group_cipher());
        let modern_ciphers = !ciphers.any_wep() && !ciphers.any_tkip();
        let pmf_required = caps.mfp_capable() && caps.mfp_required();
        let pmf_optional = caps.mfp_capable() && !caps.mfp_required();
        return if sha256 && !sha1 && modern_ciphers && pmf_required {
            SecurityProfile::Wpa3Enterprise
        } else if sha256 && legacy && modern_ciphers && pmf_optional {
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
        rsne_with_ciphers(0x04, 0x04, akms, caps)
    }

    /// RSNE body: version 1, group cipher 00-0F-AC:`group`, one pairwise
    /// cipher 00-0F-AC:`pairwise`, the given AKM types and capabilities.
    fn rsne_with_ciphers(group: u8, pairwise: u8, akms: &[u8], caps: u16) -> Rsne {
        let mut v = std::vec::Vec::from([
            0x01u8, 0x00, 0x00, 0x0f, 0xac, group, 0x01, 0x00, 0x00, 0x0f, 0xac, pairwise,
        ]);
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
        assert_eq!(c(&[1, 5], MFPC), SecurityProfile::Wpa3EnterpriseTransition);
        assert_eq!(c(&[5], MFPC), SecurityProfile::Wpa2Enterprise);
        assert_eq!(c(&[1, 5], 0), SecurityProfile::Wpa2Enterprise);
        assert_eq!(c(&[12], MFPC | MFPR), SecurityProfile::Wpa3Enterprise192);
        assert_eq!(c(&[18], MFPC | MFPR), SecurityProfile::Owe);
        assert_eq!(c(&[], 0), SecurityProfile::RsnOther);
    }

    #[test]
    fn wpa3_enterprise_labelling_rule() {
        fn c(akms: &[u8], caps: u16) -> SecurityProfile {
            classify(Some(&rsne_with(akms, caps)), None, true, false)
        }
        // Only mode: AKM 5 without AKM 1, MFPC + MFPR.
        assert_eq!(c(&[5], MFPC | MFPR), SecurityProfile::Wpa3Enterprise);
        assert_eq!(c(&[3, 5], MFPC | MFPR), SecurityProfile::Wpa3Enterprise);
        // AKM 1 present with PMF required: neither only mode (AKM 1
        // enabled) nor transition mode (MFPR set).
        assert_eq!(c(&[1, 5], MFPC | MFPR), SecurityProfile::Wpa2Enterprise);
        assert_eq!(c(&[1], MFPC | MFPR), SecurityProfile::Wpa2Enterprise);
        // MFPR without MFPC is invalid, so not WPA3-Enterprise.
        assert_eq!(c(&[5], MFPR), SecurityProfile::Wpa2Enterprise);
        // Transition: AKM 5 plus AKM 1 or 3, MFPC only.
        assert_eq!(c(&[1, 5], MFPC), SecurityProfile::Wpa3EnterpriseTransition);
        assert_eq!(c(&[3, 5], MFPC), SecurityProfile::Wpa3EnterpriseTransition);
        assert_eq!(c(&[1, 3], MFPC), SecurityProfile::Wpa2Enterprise);
        // TKIP (type 2) or WEP-104 (type 5) as group or pairwise cipher
        // rules out the WPA3-Enterprise labels.
        let tkip_pairwise = rsne_with_ciphers(0x04, 0x02, &[5], MFPC | MFPR);
        assert_eq!(
            classify(Some(&tkip_pairwise), None, true, false),
            SecurityProfile::Wpa2Enterprise
        );
        let tkip_group = rsne_with_ciphers(0x02, 0x04, &[1, 5], MFPC);
        assert_eq!(
            classify(Some(&tkip_group), None, true, false),
            SecurityProfile::Wpa2Enterprise
        );
        let wep_group = rsne_with_ciphers(0x05, 0x04, &[5], MFPC | MFPR);
        assert_eq!(
            classify(Some(&wep_group), None, true, false),
            SecurityProfile::Wpa2Enterprise
        );
        // GCMP-256 (type 9) is fine.
        let gcmp = rsne_with_ciphers(0x09, 0x09, &[5], MFPC | MFPR);
        assert_eq!(
            classify(Some(&gcmp), None, true, false),
            SecurityProfile::Wpa3Enterprise
        );
        // Suite B 192-bit is labelled from the AKM alone; `assess` reports
        // the missing PMF requirement as a finding.
        assert_eq!(c(&[12], 0), SecurityProfile::Wpa3Enterprise192);
        assert_eq!(c(&[1, 12], MFPC), SecurityProfile::Wpa3Enterprise192);
    }

    #[test]
    fn wpa3_personal_and_akm13_labels_are_akm_defined() {
        // followup-03: the WEP/TKIP exclusion is NOT applied to the
        // WPA3-Personal labels (the cited AOSP paraphrase checks ciphers only
        // for WPA3-Enterprise; see docs/design.md). The cipher problem is
        // still reported by `assess` as `TkipCipherSuite` / `WepCipherSuite`.
        // TKIP = 00-0F-AC:2, WEP-104 = 00-0F-AC:5, CCMP-128 = 00-0F-AC:4.
        let sae_tkip_group = rsne_with_ciphers(0x02, 0x04, &[8], MFPC | MFPR);
        assert_eq!(
            classify(Some(&sae_tkip_group), None, true, false),
            SecurityProfile::Wpa3Personal
        );
        let sae_wep_group = rsne_with_ciphers(0x05, 0x04, &[8], MFPC | MFPR);
        assert_eq!(
            classify(Some(&sae_wep_group), None, true, false),
            SecurityProfile::Wpa3Personal
        );
        let transition_tkip = rsne_with_ciphers(0x04, 0x02, &[2, 8], MFPC);
        assert_eq!(
            classify(Some(&transition_tkip), None, true, false),
            SecurityProfile::Wpa3PersonalTransition
        );
        // AKM 13 (FT-802.1X-SHA384) alone stays `Wpa2Enterprise` (unchanged;
        // see docs/design.md "WPA3-Personal ciphers and AKM 13").
        let akm13 = rsne_with(&[13], MFPC | MFPR);
        assert_eq!(
            classify(Some(&akm13), None, true, false),
            SecurityProfile::Wpa2Enterprise
        );
    }

    #[test]
    fn akm_types_21_to_23() {
        fn c(akms: &[u8], caps: u16) -> SecurityProfile {
            classify(Some(&rsne_with(akms, caps)), None, true, false)
        }
        // PASN is in no profile family.
        assert_eq!(c(&[21], 0), SecurityProfile::RsnOther);
        assert_eq!(c(&[21], MFPC | MFPR), SecurityProfile::RsnOther);
        // 802.1X-SHA384 and FT-802.1X-SHA384 (22) are enterprise AKMs but
        // meet no WPA3 rule above.
        assert_eq!(c(&[23], MFPC | MFPR), SecurityProfile::Wpa2Enterprise);
        assert_eq!(c(&[22], MFPC | MFPR), SecurityProfile::Wpa2Enterprise);
        // They do not prevent the WPA3-Enterprise label when AKM 5 is there.
        assert_eq!(c(&[5, 23], MFPC | MFPR), SecurityProfile::Wpa3Enterprise);
        // Mixed with PSK: enterprise is checked first, as before.
        assert_eq!(c(&[2, 23], MFPC), SecurityProfile::Wpa2Enterprise);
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
