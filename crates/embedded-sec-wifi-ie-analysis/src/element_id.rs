//! Typed element identifiers.
//!
//! Numeric values follow the element ID table of IEEE 802.11-2020 clause
//! 9.4.2.1 (cited, not reproduced). Only identifiers this crate validates are
//! named; every other value is preserved as [`ElementId::Unknown`].

use core::fmt;

/// Element ID (first octet of an element).
///
/// Construct with [`ElementId::from_u8`] (or `From<u8>`); constructing
/// `Unknown(x)` manually with an `x` that has a named variant yields a value
/// that does not compare equal to the named variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ElementId {
    /// SSID (0).
    Ssid,
    /// Supported Rates and BSS Membership Selectors (1).
    SupportedRates,
    /// DSSS Parameter Set (3).
    DsssParameterSet,
    /// Traffic Indication Map (5).
    Tim,
    /// IBSS Parameter Set (6).
    IbssParameterSet,
    /// Country (7).
    Country,
    /// BSS Load (11).
    BssLoad,
    /// Power Constraint (32).
    PowerConstraint,
    /// Channel Switch Announcement (37).
    ChannelSwitchAnnouncement,
    /// ERP (42).
    Erp,
    /// HT Capabilities (45).
    HtCapabilities,
    /// RSN (48).
    Rsn,
    /// Extended Supported Rates and BSS Membership Selectors (50).
    ExtendedSupportedRates,
    /// Mobility Domain (54).
    MobilityDomain,
    /// HT Operation (61).
    HtOperation,
    /// Extended Capabilities (127).
    ExtendedCapabilities,
    /// VHT Capabilities (191).
    VhtCapabilities,
    /// VHT Operation (192).
    VhtOperation,
    /// Vendor Specific (221).
    VendorSpecific,
    /// RSN Extension (244).
    RsnExtension,
    /// Element ID Extension present (255); see [`ExtElementId`].
    Extension,
    /// Any other value, preserved verbatim.
    Unknown(u8),
}

impl ElementId {
    /// Maps a raw element ID octet to a typed value.
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Ssid,
            1 => Self::SupportedRates,
            3 => Self::DsssParameterSet,
            5 => Self::Tim,
            6 => Self::IbssParameterSet,
            7 => Self::Country,
            11 => Self::BssLoad,
            32 => Self::PowerConstraint,
            37 => Self::ChannelSwitchAnnouncement,
            42 => Self::Erp,
            45 => Self::HtCapabilities,
            48 => Self::Rsn,
            50 => Self::ExtendedSupportedRates,
            54 => Self::MobilityDomain,
            61 => Self::HtOperation,
            127 => Self::ExtendedCapabilities,
            191 => Self::VhtCapabilities,
            192 => Self::VhtOperation,
            221 => Self::VendorSpecific,
            244 => Self::RsnExtension,
            255 => Self::Extension,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw element ID octet.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Ssid => 0,
            Self::SupportedRates => 1,
            Self::DsssParameterSet => 3,
            Self::Tim => 5,
            Self::IbssParameterSet => 6,
            Self::Country => 7,
            Self::BssLoad => 11,
            Self::PowerConstraint => 32,
            Self::ChannelSwitchAnnouncement => 37,
            Self::Erp => 42,
            Self::HtCapabilities => 45,
            Self::Rsn => 48,
            Self::ExtendedSupportedRates => 50,
            Self::MobilityDomain => 54,
            Self::HtOperation => 61,
            Self::ExtendedCapabilities => 127,
            Self::VhtCapabilities => 191,
            Self::VhtOperation => 192,
            Self::VendorSpecific => 221,
            Self::RsnExtension => 244,
            Self::Extension => 255,
            Self::Unknown(other) => other,
        }
    }

    /// Short human-readable name; `"unknown"` for [`ElementId::Unknown`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ssid => "SSID",
            Self::SupportedRates => "Supported Rates",
            Self::DsssParameterSet => "DSSS Parameter Set",
            Self::Tim => "TIM",
            Self::IbssParameterSet => "IBSS Parameter Set",
            Self::Country => "Country",
            Self::BssLoad => "BSS Load",
            Self::PowerConstraint => "Power Constraint",
            Self::ChannelSwitchAnnouncement => "Channel Switch Announcement",
            Self::Erp => "ERP",
            Self::HtCapabilities => "HT Capabilities",
            Self::Rsn => "RSN",
            Self::ExtendedSupportedRates => "Extended Supported Rates",
            Self::MobilityDomain => "Mobility Domain",
            Self::HtOperation => "HT Operation",
            Self::ExtendedCapabilities => "Extended Capabilities",
            Self::VhtCapabilities => "VHT Capabilities",
            Self::VhtOperation => "VHT Operation",
            Self::VendorSpecific => "Vendor Specific",
            Self::RsnExtension => "RSN Extension",
            Self::Extension => "Element ID Extension",
            Self::Unknown(_) => "unknown",
        }
    }

    /// Whether the element may appear at most once in a Beacon or Probe
    /// Response frame body.
    #[must_use]
    pub const fn is_singleton(self) -> bool {
        !matches!(
            self,
            Self::VendorSpecific | Self::Extension | Self::Unknown(_)
        )
    }

    /// Body-length rule for this element, used by validation.
    #[must_use]
    pub const fn length_rule(self) -> LengthRule {
        match self {
            // SSID over-length is reported by a dedicated finding.
            Self::Ssid | Self::Country | Self::Unknown(_) => LengthRule::Any,
            Self::SupportedRates => LengthRule::Range { min: 1, max: 8 },
            Self::DsssParameterSet | Self::PowerConstraint | Self::Erp => LengthRule::Exact(1),
            Self::Tim => LengthRule::Range { min: 4, max: 254 },
            Self::IbssParameterSet => LengthRule::Exact(2),
            Self::BssLoad | Self::VhtOperation => LengthRule::Exact(5),
            Self::ChannelSwitchAnnouncement | Self::MobilityDomain => LengthRule::Exact(3),
            Self::HtCapabilities => LengthRule::Exact(26),
            Self::HtOperation => LengthRule::Exact(22),
            Self::VhtCapabilities => LengthRule::Exact(12),
            Self::Rsn => LengthRule::Range { min: 2, max: 255 },
            Self::VendorSpecific => LengthRule::Range { min: 3, max: 255 },
            // Extension with length 0 is reported as `MissingExtensionId`.
            Self::Extension => LengthRule::Any,
            Self::ExtendedSupportedRates | Self::ExtendedCapabilities | Self::RsnExtension => {
                LengthRule::Range { min: 1, max: 255 }
            }
        }
    }

    /// Relative position in the Beacon / Probe Response frame body order
    /// (paraphrased subset of IEEE 802.11-2020 clause 9.3.3, Beacon frame
    /// body table). `None` for elements whose position is not checked.
    pub(crate) const fn order_rank(self) -> Option<u8> {
        match self {
            Self::Ssid => Some(1),
            Self::SupportedRates => Some(2),
            Self::DsssParameterSet => Some(3),
            Self::IbssParameterSet => Some(4),
            Self::Tim => Some(5),
            Self::Country => Some(6),
            Self::PowerConstraint => Some(7),
            Self::ChannelSwitchAnnouncement => Some(8),
            Self::Erp => Some(9),
            Self::ExtendedSupportedRates => Some(10),
            Self::Rsn => Some(11),
            Self::BssLoad => Some(12),
            Self::MobilityDomain => Some(13),
            Self::HtCapabilities => Some(14),
            Self::HtOperation => Some(15),
            Self::ExtendedCapabilities => Some(16),
            Self::VhtCapabilities => Some(17),
            Self::VhtOperation => Some(18),
            Self::VendorSpecific | Self::RsnExtension | Self::Extension | Self::Unknown(_) => None,
        }
    }
}

impl From<u8> for ElementId {
    fn from(value: u8) -> Self {
        Self::from_u8(value)
    }
}

impl From<ElementId> for u8 {
    fn from(value: ElementId) -> Self {
        value.to_u8()
    }
}

impl fmt::Display for ElementId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(v) => write!(f, "unknown element {v}"),
            known => write!(f, "{} ({})", known.name(), known.to_u8()),
        }
    }
}

/// Element ID Extension (first body octet of an element with ID 255).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExtElementId {
    /// OWE Diffie-Hellman Parameter (32; RFC 8110).
    OweDhParameter,
    /// HE Capabilities (35).
    HeCapabilities,
    /// HE Operation (36).
    HeOperation,
    /// Any other value, preserved verbatim.
    Unknown(u8),
}

impl ExtElementId {
    /// Maps a raw extension ID octet to a typed value.
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            32 => Self::OweDhParameter,
            35 => Self::HeCapabilities,
            36 => Self::HeOperation,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw extension ID octet.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::OweDhParameter => 32,
            Self::HeCapabilities => 35,
            Self::HeOperation => 36,
            Self::Unknown(other) => other,
        }
    }

    /// Whether the extension element may appear at most once.
    #[must_use]
    pub const fn is_singleton(self) -> bool {
        !matches!(self, Self::Unknown(_))
    }
}

impl From<u8> for ExtElementId {
    fn from(value: u8) -> Self {
        Self::from_u8(value)
    }
}

impl From<ExtElementId> for u8 {
    fn from(value: ExtElementId) -> Self {
        value.to_u8()
    }
}

impl fmt::Display for ExtElementId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OweDhParameter => f.write_str("OWE DH Parameter (255/32)"),
            Self::HeCapabilities => f.write_str("HE Capabilities (255/35)"),
            Self::HeOperation => f.write_str("HE Operation (255/36)"),
            Self::Unknown(v) => write!(f, "unknown extension element 255/{v}"),
        }
    }
}

/// Permitted body length of an element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LengthRule {
    /// No length constraint is checked.
    Any,
    /// Body must be exactly this many octets.
    Exact(u8),
    /// Body length must lie in `min..=max`.
    Range {
        /// Minimum body length.
        min: u8,
        /// Maximum body length.
        max: u8,
    },
}

impl LengthRule {
    /// Whether `len` satisfies the rule.
    #[must_use]
    pub const fn accepts(self, len: u8) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(n) => len == n,
            Self::Range { min, max } => len >= min && len <= max,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_octet_round_trips() {
        for v in 0..=u8::MAX {
            assert_eq!(ElementId::from_u8(v).to_u8(), v);
            assert_eq!(ExtElementId::from_u8(v).to_u8(), v);
        }
    }

    #[test]
    fn known_values_are_named() {
        assert_eq!(ElementId::from_u8(0), ElementId::Ssid);
        assert_eq!(ElementId::from_u8(48), ElementId::Rsn);
        assert_eq!(ElementId::from_u8(221), ElementId::VendorSpecific);
        assert_eq!(ElementId::from_u8(255), ElementId::Extension);
        assert_eq!(ElementId::from_u8(2), ElementId::Unknown(2));
        assert_eq!(ExtElementId::from_u8(35), ExtElementId::HeCapabilities);
        assert_eq!(ExtElementId::from_u8(200), ExtElementId::Unknown(200));
    }

    #[test]
    fn singleton_classification() {
        assert!(ElementId::Ssid.is_singleton());
        assert!(ElementId::Rsn.is_singleton());
        assert!(!ElementId::VendorSpecific.is_singleton());
        assert!(!ElementId::Unknown(9).is_singleton());
        assert!(!ElementId::Extension.is_singleton());
        assert!(ExtElementId::HeOperation.is_singleton());
        assert!(!ExtElementId::Unknown(1).is_singleton());
    }

    #[test]
    fn length_rules() {
        assert!(LengthRule::Exact(1).accepts(1));
        assert!(!LengthRule::Exact(1).accepts(0));
        assert!(!LengthRule::Exact(1).accepts(2));
        let r = ElementId::SupportedRates.length_rule();
        assert!(!r.accepts(0));
        assert!(r.accepts(1));
        assert!(r.accepts(8));
        assert!(!r.accepts(9));
        assert!(LengthRule::Any.accepts(255));
        assert!(!ElementId::VendorSpecific.length_rule().accepts(2));
        assert!(ElementId::VendorSpecific.length_rule().accepts(3));
    }

    #[test]
    fn display_is_stable() {
        use std::string::ToString;
        assert_eq!(ElementId::Rsn.to_string(), "RSN (48)");
        assert_eq!(ElementId::Unknown(2).to_string(), "unknown element 2");
        assert_eq!(ExtElementId::Unknown(7).to_string(), "unknown extension element 255/7");
    }
}
