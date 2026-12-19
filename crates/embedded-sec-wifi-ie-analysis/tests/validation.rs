//! Integration tests through the public API only. Fixtures are synthetic.

use embedded_sec_wifi_ie_analysis::{
    validate, validate_with, ElementId, Elements, Error, ExtElementId, FindingKind, Oui,
    Severity, ValidationConfig, DEFAULT_MAX_ELEMENTS,
};

/// Synthetic 2.4 GHz Beacon IE region (offsets in comments):
///
/// ```text
///  0: 00 04 'l' 'a' 'b' '1'          SSID "lab1"
///  6: 01 04 82 84 8b 96              Supported Rates 1,2,5.5,11 Mb/s (basic)
/// 12: 03 01 06                       DSSS Parameter Set, channel 6
/// 15: 05 04 00 01 00 00              TIM: DTIM count 0, period 1, ctrl 0, bitmap 00
/// 21: 30 14 <20 octets>              RSN (WPA2-PSK/CCMP body, see below)
/// 43: dd 07 00 50 f2 02 01 01 00     Vendor Specific, OUI 00:50:f2 type 2
/// 52: ff 03 23 00 00                 Extension 255/35 (HE Capabilities, truncated payload ok)
/// 57: end
/// ```
const BEACON: [u8; 57] = [
    0x00, 0x04, b'l', b'a', b'b', b'1', //
    0x01, 0x04, 0x82, 0x84, 0x8b, 0x96, //
    0x03, 0x01, 0x06, //
    0x05, 0x04, 0x00, 0x01, 0x00, 0x00, //
    0x30, 0x14, // RSN, length 20
    0x01, 0x00, // version 1
    0x00, 0x0f, 0xac, 0x04, // group CCMP-128
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, // 1 pairwise: CCMP-128
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, // 1 AKM: PSK
    0x00, 0x00, // RSN capabilities
    0xdd, 0x07, 0x00, 0x50, 0xf2, 0x02, 0x01, 0x01, 0x00, //
    0xff, 0x03, 0x23, 0x00, 0x00,
];

#[test]
fn synthetic_beacon_walks_cleanly() {
    let ids: Vec<ElementId> = Elements::new(&BEACON).map(|e| e.unwrap().id()).collect();
    assert_eq!(
        ids,
        [
            ElementId::Ssid,
            ElementId::SupportedRates,
            ElementId::DsssParameterSet,
            ElementId::Tim,
            ElementId::Rsn,
            ElementId::VendorSpecific,
            ElementId::Extension,
        ]
    );
    let report = validate::<8>(&BEACON, &ValidationConfig::new());
    assert!(report.is_clean(), "{:?}", report.findings());
    let s = report.summary();
    assert_eq!(s.element_count, 7);
    assert_eq!(s.vendor_count, 1);
    assert_eq!(s.extension_count, 1);
    assert_eq!(s.unknown_count, 0);
    assert_eq!(s.bytes_walked, 57);
    assert!(s.complete);
    assert_eq!(s.highest_severity, None);
}

#[test]
fn vendor_and_extension_details() {
    let vendor = Elements::new(&BEACON)
        .filter_map(Result::ok)
        .find(|e| e.id() == ElementId::VendorSpecific)
        .unwrap();
    assert_eq!(vendor.offset(), 43);
    assert_eq!(vendor.vendor_oui(), Some(Oui([0x00, 0x50, 0xf2])));
    assert_eq!(vendor.vendor_type(), Some(2));
    let ext = Elements::new(&BEACON)
        .filter_map(Result::ok)
        .find(|e| e.id() == ElementId::Extension)
        .unwrap();
    assert_eq!(ext.ext_id(), Some(ExtElementId::HeCapabilities));
    assert_eq!(ext.ext_body(), Some(&[0x00, 0x00][..]));
}

#[test]
fn every_truncation_point_is_reported_or_clean() {
    // Cutting the region at every element boundary yields a complete walk;
    // cutting anywhere else yields exactly one framing error.
    let boundaries = [0usize, 6, 12, 15, 21, 43, 52, 57];
    for cut in 0..=BEACON.len() {
        let mut cfg = ValidationConfig::new();
        cfg.require_ssid = false;
        cfg.require_supported_rates = false;
        let report = validate::<8>(&BEACON[..cut], &cfg);
        let complete = report.summary().complete;
        assert_eq!(complete, boundaries.contains(&cut), "cut {cut}");
        if !complete {
            assert_eq!(report.summary().highest_severity, Some(Severity::Error));
            let last_complete = boundaries.iter().copied().filter(|b| *b < cut).max().unwrap();
            assert_eq!(report.summary().bytes_walked, last_complete);
        }
    }
}

#[test]
fn iterator_error_values() {
    let mut it = Elements::new(&BEACON[..23]);
    for _ in 0..4 {
        assert!(it.next().unwrap().is_ok());
    }
    // RSN header at offset 21 declares 20 octets; 0 remain.
    assert_eq!(
        it.next(),
        Some(Err(Error::TruncatedBody {
            offset: 21,
            id: ElementId::Rsn,
            declared: 20,
            available: 0
        }))
    );
    assert_eq!(it.next(), None);
}

#[test]
fn default_budget_allows_256_elements_but_not_257() {
    let at_limit = vec![0xdd_u8, 0x00].repeat(usize::from(DEFAULT_MAX_ELEMENTS));
    let mut cfg = ValidationConfig::new();
    cfg.require_ssid = false;
    cfg.require_supported_rates = false;
    // Zero-length vendor elements violate the 3-octet minimum: one finding
    // each, so use a callback and count framing findings only.
    let mut budget_findings = 0;
    let s = validate_with(&at_limit, &cfg, |f| {
        if matches!(f.kind, FindingKind::ElementBudgetExhausted { .. }) {
            budget_findings += 1;
        }
    });
    assert!(s.complete);
    assert_eq!(budget_findings, 0);
    assert_eq!(s.element_count, DEFAULT_MAX_ELEMENTS);

    let over = vec![0xdd_u8, 0x00].repeat(usize::from(DEFAULT_MAX_ELEMENTS) + 1);
    let mut budget_findings = 0;
    let s = validate_with(&over, &cfg, |f| {
        if matches!(f.kind, FindingKind::ElementBudgetExhausted { limit: 256 }) {
            budget_findings += 1;
        }
    });
    assert!(!s.complete);
    assert_eq!(budget_findings, 1);
}

#[test]
fn findings_display_is_human_readable() {
    let report = validate::<4>(&[0x00, 0x21], &ValidationConfig::new());
    let text = report.findings()[0].to_string();
    assert!(text.starts_with("error: "), "{text}");
    assert!(text.contains("SSID"), "{text}");
}

#[test]
fn ht_and_vht_fixed_lengths() {
    let mut cfg = ValidationConfig::new();
    cfg.require_ssid = false;
    cfg.require_supported_rates = false;
    let mut ht = vec![45u8, 26];
    ht.extend_from_slice(&[0u8; 26]);
    assert!(validate::<4>(&ht, &cfg).is_clean());
    let mut ht_short = vec![45u8, 25];
    ht_short.extend_from_slice(&[0u8; 25]);
    assert!(validate::<4>(&ht_short, &cfg).contains(FindingKind::UnexpectedLength {
        id: ElementId::HtCapabilities,
        len: 25
    }));
    let vht_op = [192u8, 5, 0, 0, 0, 0, 0];
    assert!(validate::<4>(&vht_op, &cfg).is_clean());
}
