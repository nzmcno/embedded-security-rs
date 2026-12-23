//! The settings that this crate judges, with their names in both families of versions.

/// How a value is read, and which value of a switch is the weaker one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Kind {
    /// `true` or `false`; the weaker one.
    Flag(bool),
    Number,
    List,
    Text,
    /// Nobody should be able to read it back.
    Secret,
}

macro_rules! items {
    ($($variant:ident $kind:expr, $key:expr, $variable:expr;)*) => {
        /// A setting that a finding can be about.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        #[allow(missing_docs)] // `key` and `variable` give the names of the standard.
        pub enum Item {
            $($variant,)*
        }

        impl Item {
            pub(crate) const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// Name of the key in OCPP 1.6. `None` if there is none.
            #[must_use]
            pub const fn key(self) -> Option<&'static str> {
                match self {
                    $(Self::$variant => $key,)*
                }
            }

            /// Component and variable in OCPP 2.0.1 and 2.1. `None` if there is none.
            #[must_use]
            pub const fn variable(self) -> Option<(&'static str, &'static str)> {
                match self {
                    $(Self::$variant => $variable,)*
                }
            }

            pub(crate) const fn kind(self) -> Kind {
                match self {
                    $(Self::$variant => $kind,)*
                }
            }
        }
    };
}

items! {
    SecurityProfile Kind::Number, Some("SecurityProfile"), Some(("SecurityCtrlr", "SecurityProfile"));
    ProfileDowngrade Kind::Flag(true), Some("AllowSecurityProfileDowngrade"), Some(("SecurityCtrlr", "AllowSecurityProfileDowngrade"));
    TlsWildcards Kind::Flag(true), Some("AllowCentralSystemTLSWildcards"), Some(("SecurityCtrlr", "AllowCSMSTLSWildcards"));
    RootCheck Kind::Flag(false), Some("AdditionalRootCertificateCheck"), Some(("SecurityCtrlr", "AdditionalRootCertificateCheck"));
    Password Kind::Secret, Some("AuthorizationKey"), Some(("SecurityCtrlr", "BasicAuthPassword"));
    Identity Kind::Text, None, Some(("SecurityCtrlr", "Identity"));
    Organization Kind::Text, Some("CpoName"), Some(("SecurityCtrlr", "OrganizationName"));
    CertificateEntries Kind::Number, None, Some(("SecurityCtrlr", "CertificateEntries"));
    Authorization Kind::Flag(false), None, Some(("AuthCtrlr", "Enabled"));
    UnknownOffline Kind::Flag(true), Some("AllowOfflineTxForUnknownId"), Some(("AuthCtrlr", "OfflineTxForUnknownIdEnabled"));
    KnownOffline Kind::Flag(true), Some("LocalAuthorizeOffline"), Some(("AuthCtrlr", "LocalAuthorizeOffline"));
    PreAuthorize Kind::Flag(true), Some("LocalPreAuthorize"), Some(("AuthCtrlr", "LocalPreAuthorize"));
    RemoteStart Kind::Flag(false), Some("AuthorizeRemoteTxRequests"), Some(("AuthCtrlr", "AuthorizeRemoteStart"));
    RemoteAuthorizationOff Kind::Flag(true), None, Some(("AuthCtrlr", "DisableRemoteAuthorization"));
    MasterPass Kind::Text, None, Some(("AuthCtrlr", "MasterPassGroupId"));
    Cache Kind::Flag(true), Some("AuthorizationCacheEnabled"), Some(("AuthCacheCtrlr", "Enabled"));
    CacheLifeTime Kind::Number, None, Some(("AuthCacheCtrlr", "LifeTime"));
    StopOnInvalid Kind::Flag(false), Some("StopTransactionOnInvalidId"), Some(("TxCtrlr", "StopTxOnInvalidId"));
    EnergyOnInvalid Kind::Number, Some("MaxEnergyOnInvalidId"), Some(("TxCtrlr", "MaxEnergyOnInvalidId"));
    StopOnUnplug Kind::Flag(false), Some("StopTransactionOnEVSideDisconnect"), Some(("TxCtrlr", "StopTxOnEVSideDisconnect"));
    BeforeAccepted Kind::Flag(true), None, Some(("TxCtrlr", "TxBeforeAcceptedEnabled"));
    PlugAndCharge Kind::Flag(true), Some("ISO15118PnCEnabled"), Some(("ISO15118Ctrlr", "PnCEnabled"));
    ContractOffline Kind::Flag(true), Some("ContractValidationOffline"), Some(("ISO15118Ctrlr", "ContractValidationOffline"));
    FileTransfer Kind::List, Some("SupportedFileTransferProtocols"), Some(("OCPPCommCtrlr", "FileTransferProtocols"));
    MessageAttempts Kind::Number, Some("TransactionMessageAttempts"), Some(("OCPPCommCtrlr", "MessageAttempts"));
    PingInterval Kind::Number, Some("WebSocketPingInterval"), Some(("OCPPCommCtrlr", "WebSocketPingInterval"));
    ProfilePriority Kind::List, None, Some(("OCPPCommCtrlr", "NetworkConfigurationPriority"));
    ActiveProfile Kind::Number, None, Some(("OCPPCommCtrlr", "ActiveNetworkProfile"));
    TimeSource Kind::List, None, Some(("ClockCtrlr", "TimeSource"));
    Monitoring Kind::Flag(false), None, Some(("MonitoringCtrlr", "Enabled"));
    Customization Kind::Flag(true), None, Some(("CustomizationCtrlr", "CustomImplementationEnabled"));
    SlotAddress Kind::Text, None, Some(("NetworkConfiguration", "OcppCsmsUrl"));
    SlotSecurityProfile Kind::Number, None, Some(("NetworkConfiguration", "SecurityProfile"));
    SlotIdentity Kind::Text, None, Some(("NetworkConfiguration", "Identity"));
    SlotPassword Kind::Secret, None, Some(("NetworkConfiguration", "BasicAuthPassword"));
    VpnEnabled Kind::Flag(false), None, Some(("NetworkConfiguration", "VpnEnabled"));
    VpnType Kind::Text, None, Some(("NetworkConfiguration", "VpnType"));
    VpnPassword Kind::Secret, None, Some(("NetworkConfiguration", "VpnPassword"));
    VpnKey Kind::Secret, None, Some(("NetworkConfiguration", "VpnKey"));
    ApnPassword Kind::Secret, None, Some(("NetworkConfiguration", "ApnPassword"));
    SimPin Kind::Secret, None, Some(("NetworkConfiguration", "SimPin"));
}

impl Item {
    pub(crate) const COUNT: usize = Self::ALL.len();
}

/// Something that no setting shows and the caller can state in `Setup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Fact {
    /// The password of the station.
    Password,
    /// Whether the station has a certificate of its own.
    StationCertificate,
    /// Whether the station checks the signature of new firmware.
    SignedFirmware,
    /// Whether the station reports security events.
    SecurityEvents,
}

impl Fact {
    /// For example `signed firmware`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::StationCertificate => "station certificate",
            Self::SignedFirmware => "signed firmware",
            Self::SecurityEvents => "security events",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_item_has_a_place_and_a_name() {
        assert_eq!(Item::COUNT, 41);
        for (index, item) in Item::ALL.iter().enumerate() {
            assert_eq!(*item as usize, index);
            assert!(item.key().is_some() || item.variable().is_some());
        }
        assert_eq!(Item::Password.key(), Some("AuthorizationKey"));
        assert_eq!(Item::Monitoring.key(), None);
        assert_eq!(
            Item::Cache.variable(),
            Some(("AuthCacheCtrlr", "Enabled"))
        );
    }

    #[test]
    fn names_are_unique() {
        for (index, item) in Item::ALL.iter().enumerate() {
            for other in &Item::ALL[index + 1..] {
                assert!(item.key().is_none() || item.key() != other.key());
                assert!(item.variable().is_none() || item.variable() != other.variable());
            }
        }
    }
}
