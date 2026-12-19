//! Pre-RSN WPA vendor element (Element ID 221, OUI 00-50-F2, OUI type 1).
//!
//! The WPA element predates IEEE 802.11i and is defined by the Wi-Fi
//! Alliance WPA specification rather than an IEEE clause. Its body mirrors
//! the RSNE prefix (paraphrased): OUI 00-50-F2 (3), OUI type 1 (1), Version
//! (2, LE, value 1), Multicast Cipher Suite (4), Unicast Cipher Suite Count
//! (2) + list (4 each), AKM Suite Count (2) + list (4 each), optional
//! Capabilities (2). Trailing fields may be omitted at field boundaries;
//! the conventional defaults when omitted are TKIP ciphers and IEEE 802.1X
//! authentication (verify against the WPA specification).

use crate::error::{Field, ParseError};
use crate::suite::{AkmSet, AkmSuite, CipherSet, CipherSuite, SuiteList, WPA_OUI};
use crate::wire::{read_suite_list, Reader};

/// OUI type of the WPA element within OUI 00-50-F2.
pub const WPA_OUI_TYPE: u8 = 1;

/// First four body octets of a WPA vendor element.
pub(crate) const WPA_PREFIX: [u8; 4] = [WPA_OUI[0], WPA_OUI[1], WPA_OUI[2], WPA_OUI_TYPE];

/// Parsed WPA vendor element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct WpaIe {
    /// Version (always 1 after a successful parse).
    pub version: u16,
    /// Multicast (group) cipher, if present.
    pub multicast_cipher: Option<CipherSuite>,
    /// Unicast cipher list, if the count field is present.
    pub unicast_ciphers: Option<SuiteList<CipherSuite>>,
    /// Every unicast suite declared.
    pub unicast_set: CipherSet,
    /// AKM list, if the count field is present.
    pub akm_suites: Option<SuiteList<AkmSuite>>,
    /// Every AKM suite declared.
    pub akm_set: AkmSet,
    /// Capabilities field, if present.
    pub capabilities: Option<u16>,
    /// Octets following the last parsed field.
    pub trailing_len: usize,
}

impl WpaIe {
    /// Multicast cipher, defaulting to TKIP when absent.
    #[must_use]
    pub fn effective_multicast_cipher(&self) -> CipherSuite {
        self.multicast_cipher.unwrap_or(CipherSuite::Tkip)
    }

    /// Unicast cipher set, defaulting to {TKIP} when the list is absent.
    #[must_use]
    pub fn effective_unicast_set(&self) -> CipherSet {
        if self.unicast_ciphers.is_some() {
            self.unicast_set
        } else {
            CipherSet::EMPTY.with(CipherSuite::Tkip)
        }
    }

    /// AKM set, defaulting to {IEEE 802.1X} when the list is absent.
    #[must_use]
    pub fn effective_akm_set(&self) -> AkmSet {
        if self.akm_suites.is_some() {
            self.akm_set
        } else {
            AkmSet::EMPTY.with(AkmSuite::Ieee8021x)
        }
    }
}

/// Whether a Vendor Specific element body starts with the WPA OUI and type.
#[must_use]
pub fn is_wpa_vendor_body(vendor_body: &[u8]) -> bool {
    vendor_body.starts_with(&WPA_PREFIX)
}

/// Parses a WPA vendor element body (the octets after Element ID 221 and
/// Length, starting with the OUI).
///
/// # Errors
///
/// - [`ParseError::NotWpaElement`] if the body does not start with
///   00-50-F2 type 1.
/// - [`ParseError::Truncated`] if the body ends inside a field.
/// - [`ParseError::UnsupportedVersion`] if Version is not 1.
pub fn parse_wpa_ie(vendor_body: &[u8]) -> Result<WpaIe, ParseError> {
    let mut r = Reader::new(vendor_body);
    let header = r
        .take::<4>(Field::OuiHeader)
        .map_err(|_| ParseError::NotWpaElement)?;
    if header != WPA_PREFIX {
        return Err(ParseError::NotWpaElement);
    }
    let version = r.u16_le(Field::Version)?;
    if version != 1 {
        return Err(ParseError::UnsupportedVersion { version });
    }
    let mut wpa = WpaIe {
        version,
        multicast_cipher: None,
        unicast_ciphers: None,
        unicast_set: CipherSet::EMPTY,
        akm_suites: None,
        akm_set: AkmSet::EMPTY,
        capabilities: None,
        trailing_len: 0,
    };

    if r.is_empty() {
        return Ok(wpa);
    }
    wpa.multicast_cipher = Some(CipherSuite::from_wpa_selector(
        r.selector(Field::GroupCipher)?,
    ));

    if r.is_empty() {
        return Ok(wpa);
    }
    let (unicast, mask) = read_suite_list(
        &mut r,
        Field::PairwiseCount,
        Field::PairwiseList,
        CipherSuite::from_wpa_selector,
        CipherSuite::bit,
    )?;
    wpa.unicast_ciphers = Some(unicast);
    wpa.unicast_set = CipherSet::from_mask(mask);

    if r.is_empty() {
        return Ok(wpa);
    }
    let (akms, mask) = read_suite_list(
        &mut r,
        Field::AkmCount,
        Field::AkmList,
        AkmSuite::from_wpa_selector,
        AkmSuite::bit,
    )?;
    wpa.akm_suites = Some(akms);
    wpa.akm_set = AkmSet::from_mask(mask);

    if r.is_empty() {
        return Ok(wpa);
    }
    wpa.capabilities = Some(r.u16_le(Field::Capabilities)?);
    wpa.trailing_len = r.remaining();
    Ok(wpa)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WPA-Personal/TKIP vendor body, 22 octets, derived by hand:
    ///
    /// ```text
    /// 00 50 F2 01  OUI 00-50-F2, OUI type 1 (WPA)
    /// 01 00        Version 1
    /// 00 50 F2 02  Multicast cipher 00-50-F2:2 TKIP
    /// 01 00        Unicast count 1
    /// 00 50 F2 02  Unicast[0] TKIP
    /// 01 00        AKM count 1
    /// 00 50 F2 02  AKM[0] 00-50-F2:2 PSK
    /// ```
    const WPA_TKIP_PSK: [u8; 22] = [
        0x00, 0x50, 0xf2, 0x01, 0x01, 0x00, 0x00, 0x50, 0xf2, 0x02, 0x01, 0x00, 0x00, 0x50,
        0xf2, 0x02, 0x01, 0x00, 0x00, 0x50, 0xf2, 0x02,
    ];

    #[test]
    fn wpa_tkip_psk_vector() {
        let w = parse_wpa_ie(&WPA_TKIP_PSK).unwrap();
        assert_eq!(w.version, 1);
        assert_eq!(w.multicast_cipher, Some(CipherSuite::Tkip));
        assert_eq!(w.unicast_ciphers.unwrap().first(), Some(CipherSuite::Tkip));
        assert_eq!(w.akm_suites.unwrap().first(), Some(AkmSuite::Psk));
        assert!(w.effective_akm_set().any_psk());
        assert_eq!(w.capabilities, None);
        assert!(is_wpa_vendor_body(&WPA_TKIP_PSK));
    }

    #[test]
    fn rejects_other_vendor_bodies() {
        // OUI 00-50-F2 type 2 (not WPA).
        assert_eq!(
            parse_wpa_ie(&[0x00, 0x50, 0xf2, 0x02, 0x01, 0x00]),
            Err(ParseError::NotWpaElement)
        );
        assert_eq!(parse_wpa_ie(&[0x00, 0x50, 0xf2]), Err(ParseError::NotWpaElement));
        assert_eq!(parse_wpa_ie(&[]), Err(ParseError::NotWpaElement));
        assert!(!is_wpa_vendor_body(&[0x00, 0x50, 0xf2]));
    }

    #[test]
    fn truncation_and_version() {
        assert_eq!(
            parse_wpa_ie(&WPA_TKIP_PSK[..5]),
            Err(ParseError::Truncated {
                field: Field::Version
            })
        );
        assert_eq!(
            parse_wpa_ie(&[0x00, 0x50, 0xf2, 0x01, 0x02, 0x00]),
            Err(ParseError::UnsupportedVersion { version: 2 })
        );
        // Header + version only: defaults apply.
        let w = parse_wpa_ie(&WPA_TKIP_PSK[..6]).unwrap();
        assert_eq!(w.effective_multicast_cipher(), CipherSuite::Tkip);
        assert!(w.effective_unicast_set().any_tkip());
        assert!(w.effective_akm_set().contains(AkmSuite::Ieee8021x));
        for cut in 6..=WPA_TKIP_PSK.len() {
            let ok = matches!(cut, 6 | 10 | 16 | 22);
            assert_eq!(parse_wpa_ie(&WPA_TKIP_PSK[..cut]).is_ok(), ok, "cut {cut}");
        }
    }

    #[test]
    fn capabilities_and_trailing() {
        let mut v = std::vec::Vec::from(WPA_TKIP_PSK);
        v.extend_from_slice(&[0x00, 0x00, 0x99]);
        let w = parse_wpa_ie(&v).unwrap();
        assert_eq!(w.capabilities, Some(0));
        assert_eq!(w.trailing_len, 1);
    }
}
