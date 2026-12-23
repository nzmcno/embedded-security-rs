//! The keys of a configuration file.

use core::fmt;

/// Part of a configuration in which a key is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    Interface,
    Peer,
}

/// A key of the configuration file, as listed in wg(8) and wg-quick(8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// `PrivateKey`
    PrivateKey,
    /// `ListenPort`
    ListenPort,
    /// `FwMark`
    FwMark,
    /// `Address` (wg-quick)
    Address,
    /// `DNS` (wg-quick)
    Dns,
    /// `MTU` (wg-quick)
    Mtu,
    /// `Table` (wg-quick)
    Table,
    /// `PreUp` (wg-quick)
    PreUp,
    /// `PostUp` (wg-quick)
    PostUp,
    /// `PreDown` (wg-quick)
    PreDown,
    /// `PostDown` (wg-quick)
    PostDown,
    /// `SaveConfig` (wg-quick)
    SaveConfig,
    /// `PublicKey`
    PublicKey,
    /// `PresharedKey`
    PresharedKey,
    /// `AllowedIPs`
    AllowedIps,
    /// `Endpoint`
    Endpoint,
    /// `PersistentKeepalive`
    PersistentKeepalive,
}

impl Field {
    const ALL: [Self; 17] = [
        Self::PrivateKey,
        Self::ListenPort,
        Self::FwMark,
        Self::Address,
        Self::Dns,
        Self::Mtu,
        Self::Table,
        Self::PreUp,
        Self::PostUp,
        Self::PreDown,
        Self::PostDown,
        Self::SaveConfig,
        Self::PublicKey,
        Self::PresharedKey,
        Self::AllowedIps,
        Self::Endpoint,
        Self::PersistentKeepalive,
    ];

    /// The spelling used in the manual pages.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PrivateKey => "PrivateKey",
            Self::ListenPort => "ListenPort",
            Self::FwMark => "FwMark",
            Self::Address => "Address",
            Self::Dns => "DNS",
            Self::Mtu => "MTU",
            Self::Table => "Table",
            Self::PreUp => "PreUp",
            Self::PostUp => "PostUp",
            Self::PreDown => "PreDown",
            Self::PostDown => "PostDown",
            Self::SaveConfig => "SaveConfig",
            Self::PublicKey => "PublicKey",
            Self::PresharedKey => "PresharedKey",
            Self::AllowedIps => "AllowedIPs",
            Self::Endpoint => "Endpoint",
            Self::PersistentKeepalive => "PersistentKeepalive",
        }
    }

    /// Finds a key by name, in any letter case.
    pub(crate) fn from_name(name: &[u8]) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|field| field.name().as_bytes().eq_ignore_ascii_case(name))
    }

    pub(crate) const fn section(self) -> Section {
        match self {
            Self::PublicKey
            | Self::PresharedKey
            | Self::AllowedIps
            | Self::Endpoint
            | Self::PersistentKeepalive => Section::Peer,
            _ => Section::Interface,
        }
    }

    pub(crate) const fn is_hook(self) -> bool {
        matches!(
            self,
            Self::PreUp | Self::PostUp | Self::PreDown | Self::PostDown
        )
    }

    /// `true` for keys that wg-quick handles and `wg` does not document.
    pub(crate) const fn is_quick_only(self) -> bool {
        self.is_hook()
            || matches!(
                self,
                Self::Address | Self::Dns | Self::Mtu | Self::Table | Self::SaveConfig
            )
    }

    /// `true` if the manual pages allow the key several times.
    pub(crate) const fn may_repeat(self) -> bool {
        self.is_hook() || matches!(self, Self::Address | Self::Dns | Self::AllowedIps)
    }

    /// A bit of its own for each key.
    pub(crate) const fn bit(self) -> u32 {
        1 << self as u32
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_found_in_any_case() {
        let mut bits = 0;
        for field in Field::ALL {
            let name = field.name();
            assert_eq!(Field::from_name(name.as_bytes()), Some(field));
            let lower = name.to_ascii_lowercase();
            assert_eq!(Field::from_name(lower.as_bytes()), Some(field));
            assert_eq!(bits & field.bit(), 0);
            bits |= field.bit();
        }
        assert_eq!(bits, (1 << 17) - 1);
        for name in ["", "Private Key", "PrivateKeys", "PrivateKe", "Jc"] {
            assert_eq!(Field::from_name(name.as_bytes()), None);
        }
    }

    #[test]
    fn quick_only_keys_belong_to_the_interface() {
        let quick_only = Field::ALL.into_iter().filter(|field| field.is_quick_only());
        assert_eq!(quick_only.clone().count(), 9);
        for field in quick_only {
            assert_eq!(field.section(), Section::Interface);
        }
    }
}
