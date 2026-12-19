//! Hand-derived vectors through the public API.
//!
//! Every RSNE body below is derived octet by octet from the RSNE layout of
//! IEEE 802.11-2020 clause 9.4.2.24 (integers little-endian, suite selectors
//! as OUI 00-0F-AC followed by the suite type). Cipher types used: 1 WEP-40,
//! 2 TKIP, 4 CCMP-128, 9 GCMP-256, 12 BIP-GMAC-256. AKM types used: 1
//! 802.1X, 2 PSK, 5 802.1X-SHA256, 8 SAE, 12 Suite B 192-bit, 18 OWE, 23
//! 802.1X-SHA384 (0x17).
//! RSN Capabilities: bit 6 (0x0040) MFPR, bit 7 (0x0080) MFPC.
//! Capability Information: bit 0 (0x0001) ESS, bit 4 (0x0010) Privacy.
//! All other octets (SSIDs, BSSIDs, vendor OUIs other than the WPA / OWE
//! constants) are synthetic.

use embedded_sec_wifi_security_profile::{
    assess, classify, parse_rsne, AkmSuite, CipherSuite, Field, FindingKind, ParseError,
    SecurityElement, SecurityPolicy, SecurityProfile, Severity, SuiteField, SuiteSelector,
};

const CAP_ESS: u16 = 0x0001;
const CAP_ESS_PRIVACY: u16 = 0x0011;

/// Wraps `body` into an element `[id][len][body]`.
fn element(id: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![id, u8::try_from(body.len()).unwrap()];
    v.extend_from_slice(body);
    v
}

/// SSID "lab" — keeps the regions realistic; irrelevant to the analysis.
fn ssid() -> Vec<u8> {
    element(0, b"lab")
}

fn region(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut v = ssid();
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

fn run(cap: u16, ies: &[u8]) -> embedded_sec_wifi_security_profile::Assessment<16> {
    assess::<16>(cap, ies, &SecurityPolicy::recommended())
}

/// WPA2-Personal, no PMF (20 octets):
/// 01 00 | version 1
/// 00 0F AC 04 | group CCMP-128
/// 01 00 | pairwise count 1
/// 00 0F AC 04 | CCMP-128
/// 01 00 | AKM count 1
/// 00 0F AC 02 | PSK
/// 0C 00 | caps 0x000C (replay counters only; MFPC=0, MFPR=0)
const RSNE_WPA2_PSK: [u8; 20] = [
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00,
    0x0f, 0xac, 0x02, 0x0c, 0x00,
];

/// WPA3-Personal, PMF required (20 octets): as above but
/// AKM 00 0F AC 08 (SAE) and caps C0 00 = 0x00C0 (MFPR | MFPC).
const RSNE_WPA3_SAE: [u8; 20] = [
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00,
    0x0f, 0xac, 0x08, 0xc0, 0x00,
];

/// WPA3-Personal transition (24 octets):
/// 01 00 | 00 0F AC 04 | 01 00 | 00 0F AC 04 |
/// 02 00 | AKM count 2
/// 00 0F AC 02 | PSK
/// 00 0F AC 08 | SAE
/// 80 00 | caps 0x0080 (MFPC only)
const RSNE_WPA3_TRANSITION: [u8; 24] = [
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x02, 0x00, 0x00,
    0x0f, 0xac, 0x02, 0x00, 0x0f, 0xac, 0x08, 0x80, 0x00,
];

/// WPA3-Enterprise 192-bit (26 octets):
/// 01 00 | version 1
/// 00 0F AC 09 | group GCMP-256
/// 01 00 00 0F AC 09 | 1 pairwise: GCMP-256
/// 01 00 00 0F AC 0C | 1 AKM: Suite B 192-bit (12)
/// C0 00 | caps MFPR | MFPC
/// 00 00 | PMKID count 0
/// 00 0F AC 0C | group management cipher BIP-GMAC-256 (12)
const RSNE_WPA3_192: [u8; 26] = [
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x09, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x09, 0x01, 0x00, 0x00,
    0x0f, 0xac, 0x0c, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x0f, 0xac, 0x0c,
];

/// OWE (20 octets): CCMP-128 group/pairwise, AKM 00 0F AC 12 (= 18, OWE),
/// caps C0 00.
const RSNE_OWE: [u8; 20] = [
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00,
    0x0f, 0xac, 0x12, 0xc0, 0x00,
];

/// WPA/WPA2 mixed RSNE (24 octets):
/// 01 00 | version 1
/// 00 0F AC 02 | group TKIP
/// 02 00 | pairwise count 2
/// 00 0F AC 04 | CCMP-128
/// 00 0F AC 02 | TKIP
/// 01 00 00 0F AC 02 | 1 AKM: PSK
/// 00 00 | caps 0
const RSNE_MIXED: [u8; 24] = [
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x02, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x00, 0x0f, 0xac,
    0x02, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x00, 0x00,
];

/// WPA vendor body, TKIP/PSK (22 octets):
/// 00 50 F2 01 | OUI 00-50-F2 type 1
/// 01 00 | version 1
/// 00 50 F2 02 | multicast TKIP
/// 01 00 00 50 F2 02 | 1 unicast: TKIP
/// 01 00 00 50 F2 02 | 1 AKM: PSK
const WPA_TKIP_PSK: [u8; 22] = [
    0x00, 0x50, 0xf2, 0x01, 0x01, 0x00, 0x00, 0x50, 0xf2, 0x02, 0x01, 0x00, 0x00, 0x50, 0xf2,
    0x02, 0x01, 0x00, 0x00, 0x50, 0xf2, 0x02,
];

#[test]
fn rsne_vectors_parse_to_expected_fields() {
    let r = parse_rsne(&RSNE_WPA3_192).unwrap();
    assert_eq!(r.group_data_cipher, Some(CipherSuite::Gcmp256));
    assert_eq!(r.pairwise_ciphers.unwrap().first(), Some(CipherSuite::Gcmp256));
    assert_eq!(r.akm_suites.unwrap().first(), Some(AkmSuite::SuiteB192));
    assert_eq!(r.pmkid_count, Some(0));
    assert_eq!(r.group_management_cipher, Some(CipherSuite::BipGmac256));
    assert_eq!(r.trailing_len, 0);

    let t = parse_rsne(&RSNE_WPA3_TRANSITION).unwrap();
    let akms: Vec<AkmSuite> = t.akm_suites.unwrap().iter().collect();
    assert_eq!(akms, [AkmSuite::Psk, AkmSuite::Sae]);
    let caps = t.capabilities.unwrap();
    assert!(caps.mfp_capable() && !caps.mfp_required());
}

#[test]
fn wpa2_psk_without_pmf() {
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &RSNE_WPA2_PSK)]));
    assert_eq!(a.profile(), SecurityProfile::Wpa2Personal);
    assert_eq!(a.finding_count(), 1, "{:?}", a.findings());
    assert!(a.contains(FindingKind::PmfNotCapable));
    assert_eq!(a.highest_severity(), Some(Severity::Medium));
}

#[test]
fn wpa3_sae_is_clean() {
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &RSNE_WPA3_SAE)]));
    assert_eq!(a.profile(), SecurityProfile::Wpa3Personal);
    assert_eq!(a.finding_count(), 0, "{:?}", a.findings());
}

#[test]
fn wpa3_transition_reports_optional_pmf() {
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &RSNE_WPA3_TRANSITION)]));
    assert_eq!(a.profile(), SecurityProfile::Wpa3PersonalTransition);
    assert_eq!(a.finding_count(), 1, "{:?}", a.findings());
    assert!(a.contains(FindingKind::Wpa3TransitionPmfOptional));
    assert_eq!(a.highest_severity(), Some(Severity::Low));
}

#[test]
fn wpa3_enterprise_192_is_clean() {
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &RSNE_WPA3_192)]));
    assert_eq!(a.profile(), SecurityProfile::Wpa3Enterprise192);
    assert_eq!(a.finding_count(), 0, "{:?}", a.findings());
}

#[test]
fn owe_with_and_without_required_pmf() {
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &RSNE_OWE)]));
    assert_eq!(a.profile(), SecurityProfile::Owe);
    assert_eq!(a.finding_count(), 0);
    let mut weak = RSNE_OWE;
    weak[18] = 0x80; // MFPC only
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &weak)]));
    assert_eq!(a.profile(), SecurityProfile::Owe);
    assert!(a.contains(FindingKind::Wpa3PmfNotRequired));
    assert_eq!(a.highest_severity(), Some(Severity::High));
}

#[test]
fn wpa1_only() {
    let a = run(CAP_ESS_PRIVACY, &region(&[element(221, &WPA_TKIP_PSK)]));
    assert_eq!(a.profile(), SecurityProfile::Wpa1Personal);
    assert!(a.contains(FindingKind::Wpa1Advertised));
    assert!(a.contains(FindingKind::TkipCipherSuite));
    assert_eq!(a.finding_count(), 2, "{:?}", a.findings());
    assert!(a.rsne().is_none());
    assert_eq!(a.wpa().unwrap().multicast_cipher, Some(CipherSuite::Tkip));
}

#[test]
fn wpa_wpa2_mixed_mode() {
    let ies = region(&[element(48, &RSNE_MIXED), element(221, &WPA_TKIP_PSK)]);
    let a = run(CAP_ESS_PRIVACY, &ies);
    assert_eq!(a.profile(), SecurityProfile::Wpa2Personal);
    let expected = [
        FindingKind::Wpa1Advertised,
        FindingKind::TkipCipherSuite,
        FindingKind::MixedTkipCcmp,
        FindingKind::PmfNotCapable,
    ];
    let kinds: Vec<FindingKind> = a.findings().iter().map(|f| f.kind).collect();
    assert_eq!(kinds, expected);
}

#[test]
fn privacy_only_implies_wep() {
    let a = run(CAP_ESS_PRIVACY, &ssid());
    assert_eq!(a.profile(), SecurityProfile::WepImplied);
    assert!(a.contains(FindingKind::WepImplied));
    assert_eq!(a.highest_severity(), Some(Severity::Critical));
}

#[test]
fn open_network() {
    let a = run(CAP_ESS, &ssid());
    assert_eq!(a.profile(), SecurityProfile::Open);
    assert_eq!(a.findings()[0].kind, FindingKind::OpenNetwork);
    assert_eq!(a.findings()[0].severity, Severity::High);
}

#[test]
fn open_with_owe_transition_element() {
    // 50 6F 9A 1C | WFA OUI, OWE Transition Mode type
    // 02 00 00 00 00 01 | synthetic locally administered BSSID
    // 03 'o' 'w' 'e' | SSID length + synthetic SSID
    let body = [
        0x50, 0x6f, 0x9a, 0x1c, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x03, b'o', b'w', b'e',
    ];
    let a = run(CAP_ESS, &region(&[element(221, &body)]));
    assert_eq!(a.profile(), SecurityProfile::OpenOweTransition);
    assert!(a.owe_transition_advertised());
    assert!(a.contains(FindingKind::OpenOweTransition));
    assert!(!a.contains(FindingKind::OpenNetwork));
}

#[test]
fn mfpr_without_mfpc() {
    let mut body = RSNE_WPA2_PSK;
    body[18] = 0x40; // MFPR only
    body[19] = 0x00;
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &body)]));
    assert!(a.contains(FindingKind::InvalidMfpBits));
    assert!(a.contains(FindingKind::PmfNotCapable));
}

#[test]
fn unknown_akm_selector() {
    // 01 00 | 00 0F AC 04 | 01 00 00 0F AC 04 |
    // 02 00 | 00 0F AC 02 (PSK) | 02 00 00 01 (synthetic OUI 02-00-00, type 1) |
    // 80 00 (MFPC)
    let body = [
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x02, 0x00, 0x00,
        0x0f, 0xac, 0x02, 0x02, 0x00, 0x00, 0x01, 0x80, 0x00,
    ];
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &body)]));
    assert_eq!(a.profile(), SecurityProfile::Wpa2Personal);
    assert_eq!(a.finding_count(), 1, "{:?}", a.findings());
    assert!(a.contains(FindingKind::UnknownAkm));
    let r = a.rsne().unwrap();
    let second = r.akm_suites.unwrap().iter().nth(1).unwrap();
    assert_eq!(
        second,
        AkmSuite::Unknown(SuiteSelector::new([0x02, 0x00, 0x00], 1))
    );
}

#[test]
fn wep_cipher_in_rsn() {
    let mut body = RSNE_WPA2_PSK;
    body[5] = 0x01; // group cipher 00-0F-AC:1 WEP-40
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &body)]));
    assert!(a.contains(FindingKind::WepCipherSuite));
    assert_eq!(a.highest_severity(), Some(Severity::Critical));
}

#[test]
fn malformed_rsn_makes_profile_indeterminate() {
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &[0x02, 0x00])]));
    assert_eq!(a.profile(), SecurityProfile::Indeterminate);
    assert!(a.contains(FindingKind::MalformedElement {
        element: SecurityElement::Rsn,
        error: ParseError::UnsupportedVersion { version: 2 },
    }));
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &RSNE_WPA2_PSK[..7])]));
    assert!(a.contains(FindingKind::MalformedElement {
        element: SecurityElement::Rsn,
        error: ParseError::Truncated {
            field: Field::PairwiseCount
        },
    }));
}

#[test]
fn malformed_wpa_without_rsn_is_indeterminate() {
    let a = run(CAP_ESS_PRIVACY, &region(&[element(221, &WPA_TKIP_PSK[..8])]));
    assert_eq!(a.profile(), SecurityProfile::Indeterminate);
    assert!(a.contains(FindingKind::MalformedElement {
        element: SecurityElement::Wpa,
        error: ParseError::Truncated {
            field: Field::GroupCipher
        },
    }));
}

#[test]
fn duplicate_rsn_uses_first() {
    let ies = region(&[element(48, &RSNE_WPA3_SAE), element(48, &RSNE_WPA2_PSK)]);
    let a = run(CAP_ESS_PRIVACY, &ies);
    assert_eq!(a.profile(), SecurityProfile::Wpa3Personal);
    assert!(a.contains(FindingKind::DuplicateElement {
        element: SecurityElement::Rsn
    }));
}

#[test]
fn suite_overflow_still_detects_tkip() {
    // 01 00 | 00 0F AC 04 | 09 00 | 8 x (00 0F AC 04) | 00 0F AC 02 (9th: TKIP) |
    // 01 00 00 0F AC 02 | 80 00
    let mut body = vec![0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x09, 0x00];
    for _ in 0..8 {
        body.extend_from_slice(&[0x00, 0x0f, 0xac, 0x04]);
    }
    body.extend_from_slice(&[0x00, 0x0f, 0xac, 0x02]);
    body.extend_from_slice(&[0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x80, 0x00]);
    assert_eq!(body.len(), 52);
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &body)]));
    assert_eq!(a.profile(), SecurityProfile::Wpa2Personal);
    assert!(a.contains(FindingKind::SuiteListOverflow {
        element: SecurityElement::Rsn,
        field: SuiteField::Pairwise,
        declared: 9
    }));
    assert!(a.contains(FindingKind::TkipCipherSuite));
    assert!(a.contains(FindingKind::MixedTkipCcmp));
    assert_eq!(a.finding_count(), 3, "{:?}", a.findings());
}

#[test]
fn empty_suite_lists_are_flagged() {
    // 01 00 | 00 0F AC 04 | 00 00 (no pairwise) | 00 00 (no AKM)
    let body = [0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x00, 0x00, 0x00, 0x00];
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &body)]));
    assert_eq!(a.profile(), SecurityProfile::RsnOther);
    assert!(a.contains(FindingKind::EmptySuiteList {
        element: SecurityElement::Rsn,
        field: SuiteField::Pairwise
    }));
    assert!(a.contains(FindingKind::EmptySuiteList {
        element: SecurityElement::Rsn,
        field: SuiteField::Akm
    }));
}

#[test]
fn enterprise_transition() {
    // 01 00 | 00 0F AC 04 | 01 00 00 0F AC 04 |
    // 02 00 | 00 0F AC 01 (802.1X) | 00 0F AC 05 (802.1X-SHA256) | 80 00 (MFPC)
    let body = [
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x02, 0x00, 0x00,
        0x0f, 0xac, 0x01, 0x00, 0x0f, 0xac, 0x05, 0x80, 0x00,
    ];
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &body)]));
    assert_eq!(a.profile(), SecurityProfile::Wpa3EnterpriseTransition);
    assert!(a.contains(FindingKind::Wpa3TransitionPmfOptional));
}

#[test]
fn enterprise_akm_1_and_5_with_pmf_required_is_wpa2_enterprise() {
    // Same body as `enterprise_transition` but caps C0 00 (MFPC | MFPR).
    // AKM 1 is enabled, so the WPA3-Enterprise only-mode rule is not met,
    // and MFPR is set, so the transition rule is not met either.
    let body = [
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x02, 0x00, 0x00,
        0x0f, 0xac, 0x01, 0x00, 0x0f, 0xac, 0x05, 0xc0, 0x00,
    ];
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &body)]));
    assert_eq!(a.profile(), SecurityProfile::Wpa2Enterprise);
    // MFPC is set, so no PMF finding; nothing else applies.
    assert_eq!(a.finding_count(), 0, "{:?}", a.findings());
}

#[test]
fn enterprise_only_mode_akm_5() {
    // 01 00 | 00 0F AC 04 | 01 00 00 0F AC 04 |
    // 01 00 | 00 0F AC 05 (802.1X-SHA256) | C0 00 (MFPC | MFPR)
    let body = [
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x05, 0xc0, 0x00,
    ];
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &body)]));
    assert_eq!(a.profile(), SecurityProfile::Wpa3Enterprise);
    assert_eq!(a.finding_count(), 0, "{:?}", a.findings());
}

#[test]
fn akm_23_is_recognised_enterprise() {
    // 01 00 | 00 0F AC 04 | 01 00 00 0F AC 04 |
    // 01 00 | 00 0F AC 17 (type 23, 802.1X-SHA384) | C0 00 (MFPC | MFPR)
    let body = [
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x17, 0xc0, 0x00,
    ];
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &body)]));
    assert_eq!(a.profile(), SecurityProfile::Wpa2Enterprise);
    assert!(!a.contains(FindingKind::UnknownAkm));
    assert_eq!(a.finding_count(), 0, "{:?}", a.findings());
    let first = a.rsne().unwrap().akm_suites.unwrap().first();
    assert_eq!(first, Some(AkmSuite::Ieee8021xSha384));
}

#[test]
fn suite_b_192_without_pmf_required_keeps_label_and_reports() {
    // RSNE_WPA3_192 with caps octet 18 changed from C0 to 80 (MFPC only).
    let mut body = RSNE_WPA3_192;
    body[18] = 0x80;
    let a = run(CAP_ESS_PRIVACY, &region(&[element(48, &body)]));
    assert_eq!(a.profile(), SecurityProfile::Wpa3Enterprise192);
    assert!(a.contains(FindingKind::Wpa3PmfNotRequired));
}

#[test]
fn rsn_without_privacy_bit() {
    let a = run(CAP_ESS, &region(&[element(48, &RSNE_WPA3_SAE)]));
    assert!(a.contains(FindingKind::PrivacyBitInconsistent));
}

#[test]
fn truncated_region_after_rsn() {
    let mut ies = region(&[element(48, &RSNE_WPA3_SAE)]);
    ies.push(0xdd); // dangling element ID
    let a = run(CAP_ESS_PRIVACY, &ies);
    assert_eq!(a.profile(), SecurityProfile::Wpa3Personal);
    assert!(a.contains(FindingKind::IeRegionTruncated));
}

#[test]
fn element_budget() {
    let ies = region(&[element(48, &RSNE_WPA3_SAE)]);
    let mut policy = SecurityPolicy::recommended();
    policy.max_elements = 1; // only the SSID is walked
    let a = assess::<8>(CAP_ESS_PRIVACY, &ies, &policy);
    assert!(a.contains(FindingKind::ElementBudgetExhausted));
    assert_eq!(a.profile(), SecurityProfile::WepImplied);
}

#[test]
fn policy_suppression_and_override() {
    let ies = region(&[element(221, &WPA_TKIP_PSK)]);
    let mut policy = SecurityPolicy::recommended();
    policy.tkip = None;
    policy.wpa1 = Some(Severity::Critical);
    let a = assess::<8>(CAP_ESS_PRIVACY, &ies, &policy);
    assert!(!a.contains(FindingKind::TkipCipherSuite));
    assert_eq!(a.findings()[0].kind, FindingKind::Wpa1Advertised);
    assert_eq!(a.findings()[0].severity, Severity::Critical);
}

#[test]
fn classify_matches_assess() {
    let r = parse_rsne(&RSNE_WPA3_TRANSITION).unwrap();
    assert_eq!(
        classify(Some(&r), None, true, false),
        SecurityProfile::Wpa3PersonalTransition
    );
}

#[test]
fn finding_display() {
    let a = run(CAP_ESS, &ssid());
    assert_eq!(
        a.findings()[0].to_string(),
        "high: no encryption advertised (open network)"
    );
}
