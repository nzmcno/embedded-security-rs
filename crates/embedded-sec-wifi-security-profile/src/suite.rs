//! Cipher and AKM suite selectors.
//!
//! RSN selectors use OUI 00-0F-AC; the suite type values follow the cipher
//! suite selector and AKM suite selector tables of IEEE 802.11-2020 clause
//! 9.4.2.24.2 / 9.4.2.24.3 (cited, not reproduced). Pre-RSN WPA selectors use
//! OUI 00-50-F2 and are mapped onto the equivalent variants.

use core::fmt;

/// Capacity of every [`SuiteList`]: suites beyond this are inspected (their
/// flags enter the [`CipherSet`] / [`AkmSet`]) but not stored.
pub const MAX_LISTED_SUITES: usize = 8;

/// OUI used by IEEE 802.11 RSN suite selectors.
pub const IEEE_OUI: [u8; 3] = [0x00, 0x0f, 0xac];

/// OUI used by pre-RSN WPA suite selectors and the WPA vendor element.
pub const WPA_OUI: [u8; 3] = [0x00, 0x50, 0xf2];

/// Raw 4-octet suite selector: OUI (transmission order) + suite type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SuiteSelector {
    /// Organizationally Unique Identifier.
    pub oui: [u8; 3],
    /// Suite type.
    pub suite_type: u8,
}

impl SuiteSelector {
    /// Builds a selector.
    #[must_use]
    pub const fn new(oui: [u8; 3], suite_type: u8) -> Self {
        Self { oui, suite_type }
    }

    /// Decodes the selector from its four wire octets.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 4]) -> Self {
        let [a, b, c, t] = bytes;
        Self {
            oui: [a, b, c],
            suite_type: t,
        }
    }

    /// Encodes the selector as its four wire octets.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 4] {
        let [a, b, c] = self.oui;
        [a, b, c, self.suite_type]
    }
}

impl fmt::Display for SuiteSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c] = self.oui;
        write!(f, "{a:02X}-{b:02X}-{c:02X}:{}", self.suite_type)
    }
}

/// Cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CipherSuite {
    /// Use group cipher suite (00-0F-AC:0) / WPA "none" (00-50-F2:0).
    UseGroup,
    /// WEP-40 (type 1).
    Wep40,
    /// TKIP (type 2).
    Tkip,
    /// CCMP-128 (type 4).
    Ccmp128,
    /// WEP-104 (type 5).
    Wep104,
    /// BIP-CMAC-128 (type 6).
    BipCmac128,
    /// Group addressed traffic not allowed (type 7).
    GroupAddressedNotAllowed,
    /// GCMP-128 (type 8).
    Gcmp128,
    /// GCMP-256 (type 9).
    Gcmp256,
    /// CCMP-256 (type 10).
    Ccmp256,
    /// BIP-GMAC-128 (type 11).
    BipGmac128,
    /// BIP-GMAC-256 (type 12).
    BipGmac256,
    /// BIP-CMAC-256 (type 13).
    BipCmac256,
    /// Reserved or vendor selector, preserved verbatim.
    Unknown(SuiteSelector),
}

impl CipherSuite {
    /// Interprets an RSN (OUI 00-0F-AC) cipher selector.
    #[must_use]
    pub const fn from_rsn_selector(sel: SuiteSelector) -> Self {
        match sel {
            SuiteSelector {
                oui: [0x00, 0x0f, 0xac],
                suite_type,
            } => match suite_type {
                0 => Self::UseGroup,
                1 => Self::Wep40,
                2 => Self::Tkip,
                4 => Self::Ccmp128,
                5 => Self::Wep104,
                6 => Self::BipCmac128,
                7 => Self::GroupAddressedNotAllowed,
                8 => Self::Gcmp128,
                9 => Self::Gcmp256,
                10 => Self::Ccmp256,
                11 => Self::BipGmac128,
                12 => Self::BipGmac256,
                13 => Self::BipCmac256,
                _ => Self::Unknown(sel),
            },
            _ => Self::Unknown(sel),
        }
    }

    /// Interprets a pre-RSN WPA (OUI 00-50-F2) cipher selector.
    #[must_use]
    pub const fn from_wpa_selector(sel: SuiteSelector) -> Self {
        match sel {
            SuiteSelector {
                oui: [0x00, 0x50, 0xf2],
                suite_type,
            } => match suite_type {
                0 => Self::UseGroup,
                1 => Self::Wep40,
                2 => Self::Tkip,
                4 => Self::Ccmp128,
                5 => Self::Wep104,
                _ => Self::Unknown(sel),
            },
            _ => Self::Unknown(sel),
        }
    }

    /// WEP-40 or WEP-104.
    #[must_use]
    pub const fn is_wep(self) -> bool {
        matches!(self, Self::Wep40 | Self::Wep104)
    }

    /// TKIP.
    #[must_use]
    pub const fn is_tkip(self) -> bool {
        matches!(self, Self::Tkip)
    }

    /// CCMP or GCMP data cipher (any key length).
    #[must_use]
    pub const fn is_ccmp_or_gcmp(self) -> bool {
        matches!(
            self,
            Self::Ccmp128 | Self::Ccmp256 | Self::Gcmp128 | Self::Gcmp256
        )
    }

    /// Short name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UseGroup => "use-group",
            Self::Wep40 => "WEP-40",
            Self::Tkip => "TKIP",
            Self::Ccmp128 => "CCMP-128",
            Self::Wep104 => "WEP-104",
            Self::BipCmac128 => "BIP-CMAC-128",
            Self::GroupAddressedNotAllowed => "group-addressed-not-allowed",
            Self::Gcmp128 => "GCMP-128",
            Self::Gcmp256 => "GCMP-256",
            Self::Ccmp256 => "CCMP-256",
            Self::BipGmac128 => "BIP-GMAC-128",
            Self::BipGmac256 => "BIP-GMAC-256",
            Self::BipCmac256 => "BIP-CMAC-256",
            Self::Unknown(_) => "unknown",
        }
    }

    /// Bit used in [`CipherSet`]; all unknown selectors share bit 31.
    pub(crate) const fn bit(self) -> u32 {
        let index: u32 = match self {
            Self::UseGroup => 0,
            Self::Wep40 => 1,
            Self::Tkip => 2,
            Self::Ccmp128 => 4,
            Self::Wep104 => 5,
            Self::BipCmac128 => 6,
            Self::GroupAddressedNotAllowed => 7,
            Self::Gcmp128 => 8,
            Self::Gcmp256 => 9,
            Self::Ccmp256 => 10,
            Self::BipGmac128 => 11,
            Self::BipGmac256 => 12,
            Self::BipCmac256 => 13,
            Self::Unknown(_) => 31,
        };
        1u32 << index
    }
}

impl fmt::Display for CipherSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(sel) => write!(f, "unknown cipher {sel}"),
            known => f.write_str(known.name()),
        }
    }
}

/// Authentication and key management (AKM) suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AkmSuite {
    /// IEEE 802.1X (type 1; WPA 00-50-F2:1).
    Ieee8021x,
    /// PSK (type 2; WPA 00-50-F2:2).
    Psk,
    /// FT over IEEE 802.1X (type 3).
    FtIeee8021x,
    /// FT using PSK (type 4).
    FtPsk,
    /// IEEE 802.1X with SHA-256 key derivation (type 5).
    Ieee8021xSha256,
    /// PSK with SHA-256 key derivation (type 6).
    PskSha256,
    /// TDLS (type 7).
    Tdls,
    /// SAE (type 8).
    Sae,
    /// FT over SAE (type 9).
    FtSae,
    /// AP peer key (type 10).
    ApPeerKey,
    /// IEEE 802.1X Suite B, SHA-256 (type 11).
    SuiteB,
    /// IEEE 802.1X Suite B 192-bit, SHA-384 (type 12).
    SuiteB192,
    /// FT over IEEE 802.1X, SHA-384 (type 13). hostapd names this selector
    /// FT-802.1X-SUITE-B-192; the Linux kernel names it FT-8021X-SHA384.
    FtIeee8021xSha384,
    /// FILS, SHA-256 (type 14).
    FilsSha256,
    /// FILS, SHA-384 (type 15).
    FilsSha384,
    /// FT over FILS, SHA-256 (type 16).
    FtFilsSha256,
    /// FT over FILS, SHA-384 (type 17).
    FtFilsSha384,
    /// Opportunistic Wireless Encryption (type 18).
    Owe,
    /// FT using PSK, SHA-384 (type 19).
    FtPskSha384,
    /// PSK, SHA-384 (type 20).
    PskSha384,
    /// Pre-association security negotiation, PASN (type 21; added after
    /// 802.11-2020 by IEEE 802.11az). Not an access AKM of any profile
    /// family.
    Pasn,
    /// FT over IEEE 802.1X with SHA-384 key derivation, the selector that is
    /// not tied to Suite B 192-bit (type 22; added after 802.11-2020 —
    /// hostapd `RSN_AUTH_KEY_MGMT_FT_802_1X_SHA384`). Distinct from type 13
    /// ([`AkmSuite::FtIeee8021xSha384`]).
    FtIeee8021xSha384Akm22,
    /// IEEE 802.1X with SHA-384 key derivation (type 23; added after
    /// 802.11-2020 — hostapd `RSN_AUTH_KEY_MGMT_802_1X_SHA384`).
    Ieee8021xSha384,
    /// SAE with group-dependent hash, "SAE-EXT-KEY" (type 24; added after
    /// 802.11-2020 — verify against the current standard).
    SaeExtKey,
    /// FT over SAE-EXT-KEY (type 25; verify as for `SaeExtKey`).
    FtSaeExtKey,
    /// Reserved or vendor selector, preserved verbatim.
    Unknown(SuiteSelector),
}

impl AkmSuite {
    /// Interprets an RSN (OUI 00-0F-AC) AKM selector.
    #[must_use]
    pub const fn from_rsn_selector(sel: SuiteSelector) -> Self {
        match sel {
            SuiteSelector {
                oui: [0x00, 0x0f, 0xac],
                suite_type,
            } => match suite_type {
                1 => Self::Ieee8021x,
                2 => Self::Psk,
                3 => Self::FtIeee8021x,
                4 => Self::FtPsk,
                5 => Self::Ieee8021xSha256,
                6 => Self::PskSha256,
                7 => Self::Tdls,
                8 => Self::Sae,
                9 => Self::FtSae,
                10 => Self::ApPeerKey,
                11 => Self::SuiteB,
                12 => Self::SuiteB192,
                13 => Self::FtIeee8021xSha384,
                14 => Self::FilsSha256,
                15 => Self::FilsSha384,
                16 => Self::FtFilsSha256,
                17 => Self::FtFilsSha384,
                18 => Self::Owe,
                19 => Self::FtPskSha384,
                20 => Self::PskSha384,
                21 => Self::Pasn,
                22 => Self::FtIeee8021xSha384Akm22,
                23 => Self::Ieee8021xSha384,
                24 => Self::SaeExtKey,
                25 => Self::FtSaeExtKey,
                _ => Self::Unknown(sel),
            },
            _ => Self::Unknown(sel),
        }
    }

    /// Interprets a pre-RSN WPA (OUI 00-50-F2) AKM selector.
    #[must_use]
    pub const fn from_wpa_selector(sel: SuiteSelector) -> Self {
        match sel {
            SuiteSelector {
                oui: [0x00, 0x50, 0xf2],
                suite_type: 1,
            } => Self::Ieee8021x,
            SuiteSelector {
                oui: [0x00, 0x50, 0xf2],
                suite_type: 2,
            } => Self::Psk,
            _ => Self::Unknown(sel),
        }
    }

    /// PSK-based AKM (WPA/WPA2-Personal style).
    #[must_use]
    pub const fn is_psk_family(self) -> bool {
        matches!(
            self,
            Self::Psk | Self::FtPsk | Self::PskSha256 | Self::FtPskSha384 | Self::PskSha384
        )
    }

    /// SAE-based AKM (WPA3-Personal style).
    #[must_use]
    pub const fn is_sae_family(self) -> bool {
        matches!(
            self,
            Self::Sae | Self::FtSae | Self::SaeExtKey | Self::FtSaeExtKey
        )
    }

    /// IEEE 802.1X / FILS based AKM (Enterprise style).
    #[must_use]
    pub const fn is_enterprise(self) -> bool {
        matches!(
            self,
            Self::Ieee8021x
                | Self::FtIeee8021x
                | Self::Ieee8021xSha256
                | Self::SuiteB
                | Self::SuiteB192
                | Self::FtIeee8021xSha384
                | Self::FilsSha256
                | Self::FilsSha384
                | Self::FtFilsSha256
                | Self::FtFilsSha384
                | Self::FtIeee8021xSha384Akm22
                | Self::Ieee8021xSha384
        )
    }

    /// Short name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ieee8021x => "802.1X",
            Self::Psk => "PSK",
            Self::FtIeee8021x => "FT-802.1X",
            Self::FtPsk => "FT-PSK",
            Self::Ieee8021xSha256 => "802.1X-SHA256",
            Self::PskSha256 => "PSK-SHA256",
            Self::Tdls => "TDLS",
            Self::Sae => "SAE",
            Self::FtSae => "FT-SAE",
            Self::ApPeerKey => "AP-PeerKey",
            Self::SuiteB => "802.1X-SuiteB",
            Self::SuiteB192 => "802.1X-SuiteB-192",
            Self::FtIeee8021xSha384 => "FT-802.1X-SHA384",
            Self::FilsSha256 => "FILS-SHA256",
            Self::FilsSha384 => "FILS-SHA384",
            Self::FtFilsSha256 => "FT-FILS-SHA256",
            Self::FtFilsSha384 => "FT-FILS-SHA384",
            Self::Owe => "OWE",
            Self::FtPskSha384 => "FT-PSK-SHA384",
            Self::PskSha384 => "PSK-SHA384",
            Self::Pasn => "PASN",
            Self::FtIeee8021xSha384Akm22 => "FT-802.1X-SHA384 (AKM 22)",
            Self::Ieee8021xSha384 => "802.1X-SHA384",
            Self::SaeExtKey => "SAE-EXT-KEY",
            Self::FtSaeExtKey => "FT-SAE-EXT-KEY",
            Self::Unknown(_) => "unknown",
        }
    }

    /// Bit used in [`AkmSet`]: `1 << suite_type` for named suites (all
    /// types are below 31); all unknown selectors share bit 31.
    pub(crate) const fn bit(self) -> u32 {
        let index: u32 = match self {
            Self::Ieee8021x => 1,
            Self::Psk => 2,
            Self::FtIeee8021x => 3,
            Self::FtPsk => 4,
            Self::Ieee8021xSha256 => 5,
            Self::PskSha256 => 6,
            Self::Tdls => 7,
            Self::Sae => 8,
            Self::FtSae => 9,
            Self::ApPeerKey => 10,
            Self::SuiteB => 11,
            Self::SuiteB192 => 12,
            Self::FtIeee8021xSha384 => 13,
            Self::FilsSha256 => 14,
            Self::FilsSha384 => 15,
            Self::FtFilsSha256 => 16,
            Self::FtFilsSha384 => 17,
            Self::Owe => 18,
            Self::FtPskSha384 => 19,
            Self::PskSha384 => 20,
            Self::Pasn => 21,
            Self::FtIeee8021xSha384Akm22 => 22,
            Self::Ieee8021xSha384 => 23,
            Self::SaeExtKey => 24,
            Self::FtSaeExtKey => 25,
            Self::Unknown(_) => 31,
        };
        1u32 << index
    }
}

impl fmt::Display for AkmSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(sel) => write!(f, "unknown AKM {sel}"),
            known => f.write_str(known.name()),
        }
    }
}

const fn mask_of_ciphers(list: &[CipherSuite]) -> u32 {
    let mut mask = 0;
    let mut i = 0;
    while i < list.len() {
        mask |= list[i].bit();
        i += 1;
    }
    mask
}

const fn mask_of_akms(list: &[AkmSuite]) -> u32 {
    let mut mask = 0;
    let mut i = 0;
    while i < list.len() {
        mask |= list[i].bit();
        i += 1;
    }
    mask
}

const WEP_MASK: u32 = mask_of_ciphers(&[CipherSuite::Wep40, CipherSuite::Wep104]);
const TKIP_MASK: u32 = CipherSuite::Tkip.bit();
const CCMP_GCMP_MASK: u32 = mask_of_ciphers(&[
    CipherSuite::Ccmp128,
    CipherSuite::Ccmp256,
    CipherSuite::Gcmp128,
    CipherSuite::Gcmp256,
]);
const UNKNOWN_BIT: u32 = 1 << 31;

const PSK_MASK: u32 = mask_of_akms(&[
    AkmSuite::Psk,
    AkmSuite::FtPsk,
    AkmSuite::PskSha256,
    AkmSuite::FtPskSha384,
    AkmSuite::PskSha384,
]);
const SAE_MASK: u32 = mask_of_akms(&[
    AkmSuite::Sae,
    AkmSuite::FtSae,
    AkmSuite::SaeExtKey,
    AkmSuite::FtSaeExtKey,
]);
const ENTERPRISE_MASK: u32 = mask_of_akms(&[
    AkmSuite::Ieee8021x,
    AkmSuite::FtIeee8021x,
    AkmSuite::Ieee8021xSha256,
    AkmSuite::SuiteB,
    AkmSuite::SuiteB192,
    AkmSuite::FtIeee8021xSha384,
    AkmSuite::FilsSha256,
    AkmSuite::FilsSha384,
    AkmSuite::FtFilsSha256,
    AkmSuite::FtFilsSha384,
    AkmSuite::FtIeee8021xSha384Akm22,
    AkmSuite::Ieee8021xSha384,
]);

/// Set of cipher suites seen in a list (including suites beyond
/// [`MAX_LISTED_SUITES`]). All unknown selectors share one member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CipherSet(u32);

impl CipherSet {
    /// The empty set.
    pub const EMPTY: Self = Self(0);

    pub(crate) const fn from_mask(mask: u32) -> Self {
        Self(mask)
    }

    /// Returns the set with `suite` added.
    #[must_use]
    pub const fn with(self, suite: CipherSuite) -> Self {
        Self(self.0 | suite.bit())
    }

    /// Union of two sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether `suite` is a member (any `Unknown` matches any unknown member).
    #[must_use]
    pub const fn contains(self, suite: CipherSuite) -> bool {
        self.0 & suite.bit() != 0
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Contains WEP-40 or WEP-104.
    #[must_use]
    pub const fn any_wep(self) -> bool {
        self.0 & WEP_MASK != 0
    }

    /// Contains TKIP.
    #[must_use]
    pub const fn any_tkip(self) -> bool {
        self.0 & TKIP_MASK != 0
    }

    /// Contains a CCMP or GCMP data cipher.
    #[must_use]
    pub const fn any_ccmp_or_gcmp(self) -> bool {
        self.0 & CCMP_GCMP_MASK != 0
    }

    /// Contains at least one unrecognised selector.
    #[must_use]
    pub const fn has_unknown(self) -> bool {
        self.0 & UNKNOWN_BIT != 0
    }
}

/// Set of AKM suites seen in a list (including suites beyond
/// [`MAX_LISTED_SUITES`]). All unknown selectors share one member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AkmSet(u32);

impl AkmSet {
    /// The empty set.
    pub const EMPTY: Self = Self(0);

    pub(crate) const fn from_mask(mask: u32) -> Self {
        Self(mask)
    }

    /// Returns the set with `suite` added.
    #[must_use]
    pub const fn with(self, suite: AkmSuite) -> Self {
        Self(self.0 | suite.bit())
    }

    /// Union of two sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether `suite` is a member (any `Unknown` matches any unknown member).
    #[must_use]
    pub const fn contains(self, suite: AkmSuite) -> bool {
        self.0 & suite.bit() != 0
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Contains a PSK-family AKM.
    #[must_use]
    pub const fn any_psk(self) -> bool {
        self.0 & PSK_MASK != 0
    }

    /// Contains an SAE-family AKM.
    #[must_use]
    pub const fn any_sae(self) -> bool {
        self.0 & SAE_MASK != 0
    }

    /// Contains an IEEE 802.1X / FILS AKM.
    #[must_use]
    pub const fn any_enterprise(self) -> bool {
        self.0 & ENTERPRISE_MASK != 0
    }

    /// Contains at least one unrecognised selector.
    #[must_use]
    pub const fn has_unknown(self) -> bool {
        self.0 & UNKNOWN_BIT != 0
    }
}

/// Fixed-capacity list of the first [`MAX_LISTED_SUITES`] suites of a
/// suite list, plus the count the element declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SuiteList<T> {
    items: [Option<T>; MAX_LISTED_SUITES],
    stored: u8,
    declared: u16,
}

impl<T: Copy> SuiteList<T> {
    pub(crate) fn with_declared(declared: u16) -> Self {
        Self {
            items: [None; MAX_LISTED_SUITES],
            stored: 0,
            declared,
        }
    }

    /// Stores `item` if capacity remains; otherwise it is only counted by
    /// the declared count.
    pub(crate) fn push(&mut self, item: T) {
        if let Some(slot) = self.items.get_mut(usize::from(self.stored)) {
            *slot = Some(item);
            self.stored = self.stored.saturating_add(1);
        }
    }

    /// Stored suites in wire order (at most [`MAX_LISTED_SUITES`]).
    pub fn iter(&self) -> impl Iterator<Item = T> + '_ {
        self.items
            .iter()
            .take(usize::from(self.stored))
            .filter_map(|slot| *slot)
    }

    /// First suite of the list, if any.
    #[must_use]
    pub fn first(&self) -> Option<T> {
        self.items.first().copied().flatten()
    }

    /// Count field as advertised by the element.
    #[must_use]
    pub const fn declared_count(&self) -> u16 {
        self.declared
    }

    /// Number of suites stored (`min(declared, MAX_LISTED_SUITES)`).
    #[must_use]
    pub const fn stored_count(&self) -> usize {
        self.stored as usize
    }

    /// Whether more suites were declared than could be stored.
    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.declared as usize > self.stored as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsn_cipher_selectors() {
        let s = |t| SuiteSelector::new(IEEE_OUI, t);
        assert_eq!(CipherSuite::from_rsn_selector(s(4)), CipherSuite::Ccmp128);
        assert_eq!(CipherSuite::from_rsn_selector(s(2)), CipherSuite::Tkip);
        assert_eq!(CipherSuite::from_rsn_selector(s(9)), CipherSuite::Gcmp256);
        assert_eq!(CipherSuite::from_rsn_selector(s(3)), CipherSuite::Unknown(s(3)));
        assert_eq!(CipherSuite::from_rsn_selector(s(14)), CipherSuite::Unknown(s(14)));
        // Right type, wrong OUI.
        let wpa = SuiteSelector::new(WPA_OUI, 4);
        assert_eq!(CipherSuite::from_rsn_selector(wpa), CipherSuite::Unknown(wpa));
        assert_eq!(CipherSuite::from_wpa_selector(wpa), CipherSuite::Ccmp128);
    }

    #[test]
    fn akm_selectors_and_families() {
        let s = |t| SuiteSelector::new(IEEE_OUI, t);
        for t in 0..=u8::MAX {
            let akm = AkmSuite::from_rsn_selector(s(t));
            let families = [akm.is_psk_family(), akm.is_sae_family(), akm.is_enterprise()]
                .iter()
                .filter(|b| **b)
                .count();
            assert!(families <= 1, "type {t} in several families");
            let set = AkmSet::EMPTY.with(akm);
            assert_eq!(set.any_psk(), akm.is_psk_family());
            assert_eq!(set.any_sae(), akm.is_sae_family());
            assert_eq!(set.any_enterprise(), akm.is_enterprise());
            assert_eq!(set.has_unknown(), matches!(akm, AkmSuite::Unknown(_)));
        }
        assert_eq!(AkmSuite::from_rsn_selector(s(8)), AkmSuite::Sae);
        assert_eq!(AkmSuite::from_rsn_selector(s(18)), AkmSuite::Owe);
        // Types 21-23 per hostapd wpa_common.h (see docs/design.md).
        assert_eq!(AkmSuite::from_rsn_selector(s(21)), AkmSuite::Pasn);
        assert_eq!(
            AkmSuite::from_rsn_selector(s(22)),
            AkmSuite::FtIeee8021xSha384Akm22
        );
        assert_eq!(AkmSuite::from_rsn_selector(s(23)), AkmSuite::Ieee8021xSha384);
        assert!(AkmSuite::Ieee8021xSha384.is_enterprise());
        assert!(AkmSuite::FtIeee8021xSha384Akm22.is_enterprise());
        let pasn = AkmSuite::Pasn;
        assert!(!pasn.is_enterprise() && !pasn.is_psk_family() && !pasn.is_sae_family());
        // Unassigned in this table: 0, 26.
        assert_eq!(AkmSuite::from_rsn_selector(s(0)), AkmSuite::Unknown(s(0)));
        assert_eq!(AkmSuite::from_rsn_selector(s(26)), AkmSuite::Unknown(s(26)));
        // Each named type maps to bit `1 << type`.
        for t in [21u8, 22, 23] {
            let akm = AkmSuite::from_rsn_selector(s(t));
            assert_eq!(akm.bit(), 1u32 << t);
            assert!(!AkmSet::EMPTY.with(akm).has_unknown());
        }
        assert_eq!(AkmSuite::Ieee8021xSha384.name(), "802.1X-SHA384");
        assert_eq!(AkmSuite::Pasn.name(), "PASN");
        assert_eq!(
            AkmSuite::from_wpa_selector(SuiteSelector::new(WPA_OUI, 2)),
            AkmSuite::Psk
        );
        assert!(matches!(
            AkmSuite::from_wpa_selector(SuiteSelector::new(WPA_OUI, 3)),
            AkmSuite::Unknown(_)
        ));
    }

    #[test]
    fn cipher_set_predicates() {
        for t in 0..=u8::MAX {
            let c = CipherSuite::from_rsn_selector(SuiteSelector::new(IEEE_OUI, t));
            let set = CipherSet::EMPTY.with(c);
            assert!(set.contains(c));
            assert_eq!(set.any_wep(), c.is_wep());
            assert_eq!(set.any_tkip(), c.is_tkip());
            assert_eq!(set.any_ccmp_or_gcmp(), c.is_ccmp_or_gcmp());
        }
        assert!(CipherSet::EMPTY.is_empty());
        let u = CipherSet::EMPTY.union(CipherSet::EMPTY.with(CipherSuite::Tkip));
        assert!(u.any_tkip() && !u.any_ccmp_or_gcmp());
    }

    #[test]
    fn selector_bytes_round_trip_and_display() {
        use std::string::ToString;
        let sel = SuiteSelector::from_bytes([0x00, 0x0f, 0xac, 0x04]);
        assert_eq!(sel, SuiteSelector::new(IEEE_OUI, 4));
        assert_eq!(sel.to_bytes(), [0x00, 0x0f, 0xac, 0x04]);
        assert_eq!(sel.to_string(), "00-0F-AC:4");
        assert_eq!(CipherSuite::Ccmp128.to_string(), "CCMP-128");
        assert_eq!(
            AkmSuite::Unknown(SuiteSelector::new([0x02, 0, 0], 1)).to_string(),
            "unknown AKM 02-00-00:1"
        );
    }

    #[test]
    fn suite_list_capacity() {
        let mut l = SuiteList::<CipherSuite>::with_declared(10);
        for _ in 0..10 {
            l.push(CipherSuite::Ccmp128);
        }
        assert_eq!(l.stored_count(), MAX_LISTED_SUITES);
        assert_eq!(l.iter().count(), MAX_LISTED_SUITES);
        assert_eq!(l.declared_count(), 10);
        assert!(l.overflowed());
        let empty = SuiteList::<AkmSuite>::with_declared(0);
        assert_eq!(empty.first(), None);
        assert!(!empty.overflowed());
    }
}
