//! RSN element (Element ID 48) parsing.
//!
//! Layout per IEEE 802.11-2020 clause 9.4.2.24 (paraphrased), all integers
//! little-endian:
//!
//! | Field | Octets |
//! |---|---|
//! | Version | 2 |
//! | Group Data Cipher Suite | 4 |
//! | Pairwise Cipher Suite Count (m) | 2 |
//! | Pairwise Cipher Suite List | 4·m |
//! | AKM Suite Count (n) | 2 |
//! | AKM Suite List | 4·n |
//! | RSN Capabilities | 2 |
//! | PMKID Count (s) | 2 |
//! | PMKID List | 16·s |
//! | Group Management Cipher Suite | 4 |
//!
//! Every field after Version is optional, but a field may only be omitted
//! together with all fields that follow it. When omitted, the clause gives
//! defaults: CCMP-128 for the group and pairwise ciphers and 00-0F-AC:1
//! (IEEE 802.1X) for the AKM; [`Rsne`]'s `effective_*` methods apply them.

use crate::error::{Field, ParseError};
use crate::suite::{AkmSet, AkmSuite, CipherSet, CipherSuite, SuiteList};
use crate::wire::{read_suite_list, Reader};

/// Size of one PMKID.
const PMKID_LEN: usize = 16;

/// RSN Capabilities field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RsnCapabilities(pub u16);

impl RsnCapabilities {
    /// Bit 0: Preauthentication.
    pub const PREAUTHENTICATION: u16 = 1 << 0;
    /// Bit 1: No Pairwise.
    pub const NO_PAIRWISE: u16 = 1 << 1;
    /// Bit 6: Management Frame Protection Required (MFPR).
    pub const MFP_REQUIRED: u16 = 1 << 6;
    /// Bit 7: Management Frame Protection Capable (MFPC).
    pub const MFP_CAPABLE: u16 = 1 << 7;

    /// Raw field value.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Preauthentication supported.
    #[must_use]
    pub const fn preauthentication(self) -> bool {
        self.0 & Self::PREAUTHENTICATION != 0
    }

    /// No Pairwise bit set.
    #[must_use]
    pub const fn no_pairwise(self) -> bool {
        self.0 & Self::NO_PAIRWISE != 0
    }

    /// MFPR: protected management frames required.
    #[must_use]
    pub const fn mfp_required(self) -> bool {
        self.0 & Self::MFP_REQUIRED != 0
    }

    /// MFPC: protected management frames capable.
    #[must_use]
    pub const fn mfp_capable(self) -> bool {
        self.0 & Self::MFP_CAPABLE != 0
    }

    /// PTKSA Replay Counter subfield (bits 2–3).
    #[must_use]
    pub const fn ptksa_replay_counter(self) -> u8 {
        ((self.0 >> 2) & 0b11) as u8
    }

    /// GTKSA Replay Counter subfield (bits 4–5).
    #[must_use]
    pub const fn gtksa_replay_counter(self) -> u8 {
        ((self.0 >> 4) & 0b11) as u8
    }
}

/// Parsed RSN element. PMKID values are counted but never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Rsne {
    /// Version (always 1 after a successful parse).
    pub version: u16,
    /// Group Data Cipher Suite, if present.
    pub group_data_cipher: Option<CipherSuite>,
    /// Pairwise Cipher Suite list, if the count field is present.
    pub pairwise_ciphers: Option<SuiteList<CipherSuite>>,
    /// Every pairwise suite declared (not limited by list capacity).
    pub pairwise_set: CipherSet,
    /// AKM Suite list, if the count field is present.
    pub akm_suites: Option<SuiteList<AkmSuite>>,
    /// Every AKM suite declared (not limited by list capacity).
    pub akm_set: AkmSet,
    /// RSN Capabilities, if present.
    pub capabilities: Option<RsnCapabilities>,
    /// PMKID Count, if present.
    pub pmkid_count: Option<u16>,
    /// Group Management Cipher Suite, if present.
    pub group_management_cipher: Option<CipherSuite>,
    /// Octets following the last parsed field (ignored for extensibility).
    pub trailing_len: usize,
}

impl Rsne {
    const fn version_only(version: u16) -> Self {
        Self {
            version,
            group_data_cipher: None,
            pairwise_ciphers: None,
            pairwise_set: CipherSet::EMPTY,
            akm_suites: None,
            akm_set: AkmSet::EMPTY,
            capabilities: None,
            pmkid_count: None,
            group_management_cipher: None,
            trailing_len: 0,
        }
    }

    /// Group data cipher, defaulting to CCMP-128 when absent.
    #[must_use]
    pub fn effective_group_cipher(&self) -> CipherSuite {
        self.group_data_cipher.unwrap_or(CipherSuite::Ccmp128)
    }

    /// Pairwise cipher set, defaulting to {CCMP-128} when the list is absent.
    #[must_use]
    pub fn effective_pairwise_set(&self) -> CipherSet {
        if self.pairwise_ciphers.is_some() {
            self.pairwise_set
        } else {
            CipherSet::EMPTY.with(CipherSuite::Ccmp128)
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

    /// RSN Capabilities, defaulting to all-zero when absent.
    #[must_use]
    pub fn effective_capabilities(&self) -> RsnCapabilities {
        self.capabilities.unwrap_or_default()
    }
}

/// Parses an RSN element body (the octets after Element ID 48 and Length).
///
/// # Errors
///
/// - [`ParseError::Truncated`] if the body ends inside a field.
/// - [`ParseError::UnsupportedVersion`] if Version is not 1.
pub fn parse_rsne(body: &[u8]) -> Result<Rsne, ParseError> {
    let mut r = Reader::new(body);
    let version = r.u16_le(Field::Version)?;
    if version != 1 {
        return Err(ParseError::UnsupportedVersion { version });
    }
    let mut rsne = Rsne::version_only(version);

    if r.is_empty() {
        return Ok(rsne);
    }
    rsne.group_data_cipher = Some(CipherSuite::from_rsn_selector(
        r.selector(Field::GroupCipher)?,
    ));

    if r.is_empty() {
        return Ok(rsne);
    }
    let (pairwise, mask) = read_suite_list(
        &mut r,
        Field::PairwiseCount,
        Field::PairwiseList,
        CipherSuite::from_rsn_selector,
        CipherSuite::bit,
    )?;
    rsne.pairwise_ciphers = Some(pairwise);
    rsne.pairwise_set = CipherSet::from_mask(mask);

    if r.is_empty() {
        return Ok(rsne);
    }
    let (akms, mask) = read_suite_list(
        &mut r,
        Field::AkmCount,
        Field::AkmList,
        AkmSuite::from_rsn_selector,
        AkmSuite::bit,
    )?;
    rsne.akm_suites = Some(akms);
    rsne.akm_set = AkmSet::from_mask(mask);

    if r.is_empty() {
        return Ok(rsne);
    }
    rsne.capabilities = Some(RsnCapabilities(r.u16_le(Field::Capabilities)?));

    if r.is_empty() {
        return Ok(rsne);
    }
    let pmkid_count = r.u16_le(Field::PmkidCount)?;
    let pmkid_bytes = usize::from(pmkid_count)
        .checked_mul(PMKID_LEN)
        .ok_or(ParseError::Truncated {
            field: Field::PmkidList,
        })?;
    r.skip(pmkid_bytes, Field::PmkidList)?;
    rsne.pmkid_count = Some(pmkid_count);

    if r.is_empty() {
        return Ok(rsne);
    }
    rsne.group_management_cipher = Some(CipherSuite::from_rsn_selector(
        r.selector(Field::GroupManagementCipher)?,
    ));
    rsne.trailing_len = r.remaining();
    Ok(rsne)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WPA2-Personal RSNE body, 20 octets, derived by hand from the clause
    /// 9.4.2.24 layout:
    ///
    /// ```text
    /// 01 00        Version = 0x0001 (LE)
    /// 00 0F AC 04  Group Data Cipher = 00-0F-AC:4 CCMP-128
    /// 01 00        Pairwise Count = 1
    /// 00 0F AC 04  Pairwise[0] = CCMP-128
    /// 01 00        AKM Count = 1
    /// 00 0F AC 02  AKM[0] = 00-0F-AC:2 PSK
    /// 0C 00        RSN Capabilities = 0x000C: bits 2-3 = 0b11 (PTKSA
    ///              replay counter 3), MFPR (bit 6) = 0, MFPC (bit 7) = 0
    /// ```
    const WPA2_PSK: [u8; 20] = [
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00,
        0x00, 0x0f, 0xac, 0x02, 0x0c, 0x00,
    ];

    #[test]
    fn wpa2_psk_vector() {
        let r = parse_rsne(&WPA2_PSK).unwrap();
        assert_eq!(r.version, 1);
        assert_eq!(r.group_data_cipher, Some(CipherSuite::Ccmp128));
        let pw = r.pairwise_ciphers.unwrap();
        assert_eq!(pw.declared_count(), 1);
        assert_eq!(pw.first(), Some(CipherSuite::Ccmp128));
        assert_eq!(r.akm_suites.unwrap().first(), Some(AkmSuite::Psk));
        let caps = r.capabilities.unwrap();
        assert_eq!(caps.bits(), 0x000c);
        assert_eq!(caps.ptksa_replay_counter(), 3);
        assert_eq!(caps.gtksa_replay_counter(), 0);
        assert!(!caps.mfp_capable());
        assert!(!caps.mfp_required());
        assert_eq!(r.pmkid_count, None);
        assert_eq!(r.group_management_cipher, None);
        assert_eq!(r.trailing_len, 0);
    }

    #[test]
    fn truncation_at_every_offset() {
        // Field boundaries of WPA2_PSK: 2 (after version), 6 (group),
        // 8 / 12 (pairwise count / list), 14 / 18 (AKM count / list),
        // 20 (capabilities). Ending exactly there is valid except that a
        // count without its list is truncated when the count is non-zero.
        for cut in 0..=WPA2_PSK.len() {
            let res = parse_rsne(&WPA2_PSK[..cut]);
            let expect_ok = matches!(cut, 2 | 6 | 12 | 18 | 20);
            assert_eq!(res.is_ok(), expect_ok, "cut {cut}: {res:?}");
        }
        assert_eq!(
            parse_rsne(&WPA2_PSK[..1]),
            Err(ParseError::Truncated {
                field: Field::Version
            })
        );
        assert_eq!(
            parse_rsne(&WPA2_PSK[..4]),
            Err(ParseError::Truncated {
                field: Field::GroupCipher
            })
        );
        assert_eq!(
            parse_rsne(&WPA2_PSK[..7]),
            Err(ParseError::Truncated {
                field: Field::PairwiseCount
            })
        );
        assert_eq!(
            parse_rsne(&WPA2_PSK[..8]),
            Err(ParseError::Truncated {
                field: Field::PairwiseList
            })
        );
        assert_eq!(
            parse_rsne(&WPA2_PSK[..19]),
            Err(ParseError::Truncated {
                field: Field::Capabilities
            })
        );
    }

    #[test]
    fn version_only_uses_defaults() {
        let r = parse_rsne(&[0x01, 0x00]).unwrap();
        assert_eq!(r.effective_group_cipher(), CipherSuite::Ccmp128);
        assert!(r.effective_pairwise_set().contains(CipherSuite::Ccmp128));
        assert!(r.effective_akm_set().contains(AkmSuite::Ieee8021x));
        assert_eq!(r.effective_capabilities(), RsnCapabilities(0));
    }

    #[test]
    fn unsupported_versions() {
        assert_eq!(
            parse_rsne(&[0x00, 0x00]),
            Err(ParseError::UnsupportedVersion { version: 0 })
        );
        assert_eq!(
            parse_rsne(&[0x02, 0x00]),
            Err(ParseError::UnsupportedVersion { version: 2 })
        );
        // Big-endian 1 would be 0x0100 = 256.
        assert_eq!(
            parse_rsne(&[0x00, 0x01]),
            Err(ParseError::UnsupportedVersion { version: 256 })
        );
    }

    /// Full RSNE with PMKID list and group management cipher, 44 octets:
    ///
    /// ```text
    /// 01 00                    Version 1
    /// 00 0F AC 04              Group CCMP-128
    /// 01 00 00 0F AC 04        1 pairwise: CCMP-128
    /// 01 00 00 0F AC 08        1 AKM: SAE
    /// C0 00                    Caps 0x00C0: MFPR (bit 6) + MFPC (bit 7)
    /// 01 00                    PMKID Count 1
    /// 11 x 16                  PMKID (synthetic filler, never stored)
    /// 00 0F AC 06              Group Management Cipher BIP-CMAC-128
    /// AA BB                    2 trailing octets
    /// ```
    #[test]
    fn full_element_with_pmkid_and_trailing() {
        let mut v = std::vec::Vec::new();
        v.extend_from_slice(&[0x01, 0x00, 0x00, 0x0f, 0xac, 0x04]);
        v.extend_from_slice(&[0x01, 0x00, 0x00, 0x0f, 0xac, 0x04]);
        v.extend_from_slice(&[0x01, 0x00, 0x00, 0x0f, 0xac, 0x08]);
        v.extend_from_slice(&[0xc0, 0x00, 0x01, 0x00]);
        v.extend_from_slice(&[0x11; 16]);
        v.extend_from_slice(&[0x00, 0x0f, 0xac, 0x06, 0xaa, 0xbb]);
        assert_eq!(v.len(), 44);
        let r = parse_rsne(&v).unwrap();
        assert_eq!(r.pmkid_count, Some(1));
        assert_eq!(r.group_management_cipher, Some(CipherSuite::BipCmac128));
        assert_eq!(r.trailing_len, 2);
        let caps = r.effective_capabilities();
        assert!(caps.mfp_required() && caps.mfp_capable());
        // PMKID list cut short.
        assert_eq!(
            parse_rsne(&v[..30]),
            Err(ParseError::Truncated {
                field: Field::PmkidList
            })
        );
        // Ending right after the PMKID list (offset 38) is valid.
        assert!(parse_rsne(&v[..38]).is_ok());
        // Partial group management cipher.
        assert_eq!(
            parse_rsne(&v[..40]),
            Err(ParseError::Truncated {
                field: Field::GroupManagementCipher
            })
        );
    }

    #[test]
    fn more_suites_than_capacity_are_all_inspected() {
        // 10 pairwise suites: 9 x CCMP-128 then TKIP as the 10th.
        let mut v = std::vec::Vec::from([0x01u8, 0x00, 0x00, 0x0f, 0xac, 0x04, 10, 0x00]);
        for _ in 0..9 {
            v.extend_from_slice(&[0x00, 0x0f, 0xac, 0x04]);
        }
        v.extend_from_slice(&[0x00, 0x0f, 0xac, 0x02]);
        let r = parse_rsne(&v).unwrap();
        let pw = r.pairwise_ciphers.unwrap();
        assert!(pw.overflowed());
        assert_eq!(pw.declared_count(), 10);
        assert_eq!(pw.stored_count(), crate::suite::MAX_LISTED_SUITES);
        assert!(pw.iter().all(|c| c == CipherSuite::Ccmp128));
        assert!(r.pairwise_set.any_tkip());
    }

    #[test]
    fn zero_count_lists_are_present_but_empty() {
        let v = [0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x00, 0x00, 0x00, 0x00];
        let r = parse_rsne(&v).unwrap();
        assert_eq!(r.pairwise_ciphers.unwrap().declared_count(), 0);
        assert!(r.effective_pairwise_set().is_empty());
        assert!(r.effective_akm_set().is_empty());
    }
}
