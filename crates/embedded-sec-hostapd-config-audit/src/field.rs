//! The settings that the crate evaluates.

use core::fmt;

/// A setting that the crate evaluates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// `bss` (hostapd)
    Bss,
    /// `op_class` (hostapd)
    OpClass,
    /// `wpa` (hostapd)
    Wpa,
    /// `wpa_key_mgmt` (hostapd)
    WpaKeyMgmt,
    /// `wpa_pairwise` (hostapd)
    WpaPairwise,
    /// `rsn_pairwise` (hostapd)
    RsnPairwise,
    /// `group_cipher` (hostapd)
    GroupCipher,
    /// `ieee8021x` (hostapd)
    Ieee8021x,
    /// `wpa_passphrase` (hostapd)
    WpaPassphrase,
    /// `wpa_psk` (hostapd)
    WpaPsk,
    /// `wpa_psk_file` (hostapd)
    WpaPskFile,
    /// `wpa_psk_radius` (hostapd)
    WpaPskRadius,
    /// `sae_password_file` (hostapd)
    SaePasswordFile,
    /// `sae_password_psk` (hostapd)
    SaePasswordPsk,
    /// `wep_key_len_broadcast` (hostapd)
    WepKeyLenBroadcast,
    /// `wep_key_len_unicast` (hostapd)
    WepKeyLenUnicast,
    /// `wps_state` (hostapd)
    WpsState,
    /// `ap_setup_locked` (hostapd)
    ApSetupLocked,
    /// `ap_pin` (hostapd)
    ApPin,
    /// `config_methods` (hostapd)
    ConfigMethods,
    /// `ap_isolate` (hostapd)
    ApIsolate,
    /// `auth_server_shared_secret` (hostapd)
    AuthServerSharedSecret,
    /// `acct_server_shared_secret` (hostapd)
    AcctServerSharedSecret,
    /// `sae_password`
    SaePassword,
    /// `ieee80211w`
    Ieee80211w,
    /// `ocv`
    Ocv,
    /// `wep_key0`
    WepKey0,
    /// `wep_key1`
    WepKey1,
    /// `wep_key2`
    WepKey2,
    /// `wep_key3`
    WepKey3,
    /// `ctrl_interface`
    CtrlInterface,
    /// `ctrl_interface_group`
    CtrlInterfaceGroup,
    /// `update_config` (wpa_supplicant)
    UpdateConfig,
    /// `pmf` (wpa_supplicant)
    Pmf,
    /// `key_mgmt` (wpa_supplicant)
    KeyMgmt,
    /// `proto` (wpa_supplicant)
    Proto,
    /// `pairwise` (wpa_supplicant)
    Pairwise,
    /// `group` (wpa_supplicant)
    Group,
    /// `psk` (wpa_supplicant)
    Psk,
    /// `eap` (wpa_supplicant)
    Eap,
    /// `identity` (wpa_supplicant)
    Identity,
    /// `anonymous_identity` (wpa_supplicant)
    AnonymousIdentity,
    /// `password` (wpa_supplicant)
    Password,
    /// `ca_cert` (wpa_supplicant)
    CaCert,
    /// `ca_path` (wpa_supplicant)
    CaPath,
    /// `domain_match` (wpa_supplicant)
    DomainMatch,
    /// `domain_suffix_match` (wpa_supplicant)
    DomainSuffixMatch,
    /// `subject_match` (wpa_supplicant)
    SubjectMatch,
    /// `altsubject_match` (wpa_supplicant)
    AltsubjectMatch,
    /// `check_cert_subject` (wpa_supplicant)
    CheckCertSubject,
    /// `owe_only` (wpa_supplicant)
    OweOnly,
    /// `mode` (wpa_supplicant)
    Mode,
}

const HOSTAPD: &[Field] = &[
    Field::Bss,
    Field::OpClass,
    Field::Wpa,
    Field::WpaKeyMgmt,
    Field::WpaPairwise,
    Field::RsnPairwise,
    Field::GroupCipher,
    Field::Ieee8021x,
    Field::WpaPassphrase,
    Field::WpaPsk,
    Field::WpaPskFile,
    Field::WpaPskRadius,
    Field::SaePassword,
    Field::SaePasswordFile,
    Field::SaePasswordPsk,
    Field::Ieee80211w,
    Field::Ocv,
    Field::WepKey0,
    Field::WepKey1,
    Field::WepKey2,
    Field::WepKey3,
    Field::WepKeyLenBroadcast,
    Field::WepKeyLenUnicast,
    Field::WpsState,
    Field::ApSetupLocked,
    Field::ApPin,
    Field::ConfigMethods,
    Field::ApIsolate,
    Field::CtrlInterface,
    Field::CtrlInterfaceGroup,
    Field::AuthServerSharedSecret,
    Field::AcctServerSharedSecret,
];

const GLOBAL: &[Field] = &[
    Field::CtrlInterface,
    Field::CtrlInterfaceGroup,
    Field::UpdateConfig,
    Field::Pmf,
];

const NETWORK: &[Field] = &[
    Field::KeyMgmt,
    Field::Proto,
    Field::Pairwise,
    Field::Group,
    Field::Psk,
    Field::SaePassword,
    Field::Ieee80211w,
    Field::Ocv,
    Field::WepKey0,
    Field::WepKey1,
    Field::WepKey2,
    Field::WepKey3,
    Field::Eap,
    Field::Identity,
    Field::AnonymousIdentity,
    Field::Password,
    Field::CaCert,
    Field::CaPath,
    Field::DomainMatch,
    Field::DomainSuffixMatch,
    Field::SubjectMatch,
    Field::AltsubjectMatch,
    Field::CheckCertSubject,
    Field::OweOnly,
    Field::Mode,
];

fn find(fields: &[Field], name: &[u8]) -> Option<Field> {
    fields
        .iter()
        .copied()
        .find(|field| field.name().as_bytes() == name)
}

impl Field {
    /// A setting of `hostapd.conf`. The programs distinguish upper and lower case.
    pub(crate) fn hostapd(name: &[u8]) -> Option<Self> {
        find(HOSTAPD, name)
    }

    /// A setting of `wpa_supplicant.conf` outside blocks.
    pub(crate) fn global(name: &[u8]) -> Option<Self> {
        find(GLOBAL, name)
    }

    /// A setting in a `network` block of `wpa_supplicant.conf`.
    pub(crate) fn network(name: &[u8]) -> Option<Self> {
        find(NETWORK, name)
    }

    /// The name in the configuration file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bss => "bss",
            Self::OpClass => "op_class",
            Self::Wpa => "wpa",
            Self::WpaKeyMgmt => "wpa_key_mgmt",
            Self::WpaPairwise => "wpa_pairwise",
            Self::RsnPairwise => "rsn_pairwise",
            Self::GroupCipher => "group_cipher",
            Self::Ieee8021x => "ieee8021x",
            Self::WpaPassphrase => "wpa_passphrase",
            Self::WpaPsk => "wpa_psk",
            Self::WpaPskFile => "wpa_psk_file",
            Self::WpaPskRadius => "wpa_psk_radius",
            Self::SaePasswordFile => "sae_password_file",
            Self::SaePasswordPsk => "sae_password_psk",
            Self::WepKeyLenBroadcast => "wep_key_len_broadcast",
            Self::WepKeyLenUnicast => "wep_key_len_unicast",
            Self::WpsState => "wps_state",
            Self::ApSetupLocked => "ap_setup_locked",
            Self::ApPin => "ap_pin",
            Self::ConfigMethods => "config_methods",
            Self::ApIsolate => "ap_isolate",
            Self::AuthServerSharedSecret => "auth_server_shared_secret",
            Self::AcctServerSharedSecret => "acct_server_shared_secret",
            Self::SaePassword => "sae_password",
            Self::Ieee80211w => "ieee80211w",
            Self::Ocv => "ocv",
            Self::WepKey0 => "wep_key0",
            Self::WepKey1 => "wep_key1",
            Self::WepKey2 => "wep_key2",
            Self::WepKey3 => "wep_key3",
            Self::CtrlInterface => "ctrl_interface",
            Self::CtrlInterfaceGroup => "ctrl_interface_group",
            Self::UpdateConfig => "update_config",
            Self::Pmf => "pmf",
            Self::KeyMgmt => "key_mgmt",
            Self::Proto => "proto",
            Self::Pairwise => "pairwise",
            Self::Group => "group",
            Self::Psk => "psk",
            Self::Eap => "eap",
            Self::Identity => "identity",
            Self::AnonymousIdentity => "anonymous_identity",
            Self::Password => "password",
            Self::CaCert => "ca_cert",
            Self::CaPath => "ca_path",
            Self::DomainMatch => "domain_match",
            Self::DomainSuffixMatch => "domain_suffix_match",
            Self::SubjectMatch => "subject_match",
            Self::AltsubjectMatch => "altsubject_match",
            Self::CheckCertSubject => "check_cert_subject",
            Self::OweOnly => "owe_only",
            Self::Mode => "mode",
        }
    }
}

impl fmt::Display for Field {
    /// The name in the configuration file.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names;

    #[test]
    fn names_are_exact() {
        assert_eq!(Field::hostapd(b"wpa"), Some(Field::Wpa));
        assert_eq!(Field::hostapd(b"WPA"), None);
        assert_eq!(Field::hostapd(b"wpa "), None);
        assert_eq!(Field::hostapd(b""), None);
        assert_eq!(Field::hostapd(b"key_mgmt"), None);
        assert_eq!(Field::network(b"key_mgmt"), Some(Field::KeyMgmt));
        assert_eq!(Field::network(b"pmf"), None);
        assert_eq!(Field::global(b"pmf"), Some(Field::Pmf));
    }

    #[test]
    fn evaluated_settings_are_in_no_other_list() {
        for (fields, lists) in [
            (HOSTAPD, [names::HOSTAPD_NOT_JUDGED, names::HOSTAPD_NEUTRAL]),
            (GLOBAL, [names::GLOBAL_NOT_JUDGED, names::GLOBAL_NEUTRAL]),
            (NETWORK, [names::NETWORK_NOT_JUDGED, names::NETWORK_NEUTRAL]),
        ] {
            for field in fields {
                for list in lists {
                    assert!(!names::contains(list, field.name().as_bytes()), "{field}");
                }
            }
        }
    }
}
