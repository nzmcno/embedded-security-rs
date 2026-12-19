use core::fmt;

/// Field of an RSN or WPA element, used to locate parse errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// WPA vendor element OUI and OUI type.
    OuiHeader,
    /// Version.
    Version,
    /// Group Data Cipher Suite (RSN) / multicast cipher (WPA).
    GroupCipher,
    /// Pairwise (RSN) / unicast (WPA) cipher suite count.
    PairwiseCount,
    /// Pairwise (RSN) / unicast (WPA) cipher suite list.
    PairwiseList,
    /// AKM suite count.
    AkmCount,
    /// AKM suite list.
    AkmList,
    /// RSN Capabilities (RSN) / capabilities (WPA).
    Capabilities,
    /// PMKID count.
    PmkidCount,
    /// PMKID list.
    PmkidList,
    /// Group Management Cipher Suite.
    GroupManagementCipher,
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OuiHeader => "OUI header",
            Self::Version => "version",
            Self::GroupCipher => "group cipher suite",
            Self::PairwiseCount => "pairwise cipher suite count",
            Self::PairwiseList => "pairwise cipher suite list",
            Self::AkmCount => "AKM suite count",
            Self::AkmList => "AKM suite list",
            Self::Capabilities => "capabilities",
            Self::PmkidCount => "PMKID count",
            Self::PmkidList => "PMKID list",
            Self::GroupManagementCipher => "group management cipher suite",
        })
    }
}

/// Errors from [`parse_rsne`](crate::parse_rsne) and
/// [`parse_wpa_ie`](crate::parse_wpa_ie).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParseError {
    /// The body ended inside `field` (fields may only be omitted by ending
    /// the body exactly at a field boundary).
    Truncated {
        /// Field that was cut short.
        field: Field,
    },
    /// Version other than 1.
    UnsupportedVersion {
        /// Advertised version.
        version: u16,
    },
    /// The vendor element body does not start with OUI 00-50-F2, type 1.
    NotWpaElement,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { field } => write!(f, "element truncated in {field}"),
            Self::UnsupportedVersion { version } => write!(f, "unsupported version {version}"),
            Self::NotWpaElement => f.write_str("not a WPA vendor element"),
        }
    }
}

impl core::error::Error for ParseError {}
