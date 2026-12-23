//! Names of keys, components and variables.

use crate::item::Item;

/// Longest name in all versions.
pub(crate) const MAX_NAME: usize = 50;

/// What a name means to this crate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Name {
    Judged(Item),
    /// Of the standard, or data of the hardware, without a judgement here.
    NotJudged,
    /// Nearly the name of this setting.
    Similar(Item),
    /// Not in the standard.
    Vendor,
    Invalid,
}

/// Keys of OCPP 1.6, its errata, the security extension and the note on ISO 15118 that
/// this crate does not judge.
const KEYS: [&str; 40] = [
    "BlinkRepeat",
    "CentralContractValidationAllowed",
    "CertificateSignedMaxChainSize",
    "CertificateStoreMaxLength",
    "CertSigningRepeatTimes",
    "CertSigningWaitMinimum",
    "ChargeProfileMaxStackLevel",
    "ChargingScheduleAllowedChargingRateUnit",
    "ChargingScheduleMaxPeriods",
    "ClockAlignedDataInterval",
    "ConnectionTimeOut",
    "ConnectorPhaseRotation",
    "ConnectorPhaseRotationMaxLength",
    "ConnectorSwitch3to1PhaseSupported",
    "GetConfigurationMaxKeys",
    "HeartbeatInterval",
    "LightIntensity",
    "LocalAuthListEnabled",
    "LocalAuthListMaxLength",
    "MaxChargingProfilesInstalled",
    "MessageTimeout",
    "MeterValueSampleInterval",
    "MeterValuesAlignedData",
    "MeterValuesAlignedDataMaxLength",
    "MeterValuesSampledData",
    "MeterValuesSampledDataMaxLength",
    "MinimumStatusDuration",
    "NumberOfConnectors",
    "ReserveConnectorZeroSupported",
    "ResetRetries",
    "SendLocalListMaxLength",
    "StopTransactionMaxMeterValues",
    "StopTxnAlignedData",
    "StopTxnAlignedDataMaxLength",
    "StopTxnSampledData",
    "StopTxnSampledDataMaxLength",
    "SupportedFeatureProfiles",
    "SupportedFeatureProfilesMaxLength",
    "TransactionMessageRetryInterval",
    "UnlockConnectorOnEVSideDisconnect",
];

/// Components with variables that this crate judges, and their other variables.
const VARIABLES: [(&str, &[&str]); 11] = [
    (
        "SecurityCtrlr",
        &[
            "CertRenewalLeadTime",
            "CertSigningRepeatTimes",
            "CertSigningWaitMinimum",
            "MaxCertificateChainSize",
        ],
    ),
    (
        "AuthCtrlr",
        &[
            "AdditionalInfoItemsPerMessage",
            "DisabledIdTokenTypes",
            "MacAddressInAdditionalInfo",
            "SupportedIdTokenType",
            "SupportedIdTokenTypes",
        ],
    ),
    (
        "AuthCacheCtrlr",
        &["DisablePostAuthorize", "Entries", "Policy", "Storage"],
    ),
    (
        "TxCtrlr",
        &[
            "AllowEnergyTransferResumption",
            "ChargingTime",
            "EnergyTransferResumptionRandomRange",
            "EVConnectionTimeOut",
            "RemoteStartWithoutEvseId",
            "ResumptionTimeout",
            "SupportedLimits",
            "TxStartPoint",
            "TxStopPoint",
        ],
    ),
    (
        "ISO15118Ctrlr",
        &[
            "CentralContractPostValidation",
            "CentralContractValidationAllowed",
            "CertificateStatusSource",
            "ContractCertificateInstallationEnabled",
            "CountryName",
            "DisableOCSPPrefetching",
            "MaxPriceElements",
            "MaxScheduleEntries",
            "NotificationDelay",
            "NotificationMaxDelay",
            "OrganizationName",
            "ProtocolEnabled",
            "ProtocolSupported",
            "RequestedEnergyTransferMode",
            "RequestMeteringReceipt",
            "SeccId",
            "ServiceRenegotiationSupport",
            "SupportedProviders",
            "V2GCertificateInstallationEnabled",
        ],
    ),
    (
        "OCPPCommCtrlr",
        &[
            "ExternalConfigChangeDate",
            "FieldLength",
            "HeartbeatInterval",
            "MessageAttemptInterval",
            "MessageTimeout",
            "NetworkProfileConnectionAttempts",
            "OfflineThreshold",
            "PublicKeyWithSignedMeterValue",
            "QueueAllMessages",
            "ResetRetries",
            "RetryBackOffRandomRange",
            "RetryBackOffRepeatTimes",
            "RetryBackOffWaitMinimum",
            "UnlockOnEVSideDisconnect",
        ],
    ),
    (
        "ClockCtrlr",
        &[
            "DateTime",
            "NextTimeOffsetTransitionDateTime",
            "NtpServerUri",
            "NtpSource",
            "TimeAdjustmentReportingThreshold",
            "TimeOffset",
            "TimeZone",
        ],
    ),
    (
        "MonitoringCtrlr",
        &[
            "ActiveMonitoringBase",
            "ActiveMonitoringLevel",
            "ActiveMonitors",
            "BytesPerMessage",
            "ItemsPerMessage",
            "MaxPeriodicEventStreams",
            "MonitoringBase",
            "MonitoringLevel",
            "OfflineQueuingSeverity",
        ],
    ),
    ("CustomizationCtrlr", &["CustomTriggers"]),
    (
        "NetworkConfiguration",
        &[
            "Apn",
            "ApnAuthentication",
            "ApnEnabled",
            "ApnUserName",
            "CsmsRootCertificateHashAlgorithm",
            "CsmsRootCertificateIssuerKeyHash",
            "CsmsRootCertificateIssuerNameHash",
            "CsmsRootCertificateSerialNumber",
            "MessageTimeout",
            "OcppInterface",
            "OcppTransport",
            "OcppVersion",
            "PreferredNetwork",
            "UseOnlyPreferredNetwork",
            "VpnGroup",
            "VpnServer",
            "VpnUser",
        ],
    ),
    (
        "LocalAuthListCtrlr",
        &[
            "BytesPerMessage",
            "DisablePostAuthorize",
            "Entries",
            "ItemsPerMessage",
            "Storage",
            "SupportsExpiryDateTime",
        ],
    ),
];

/// Variables that every component can have.
const GENERIC: [&str; 9] = [
    "Active",
    "Available",
    "Enabled",
    "Model",
    "Present",
    "Problem",
    "State",
    "VendorName",
    "VersionNumber",
];

/// Other components of the standard that control something.
const CONTROLLERS: [&str; 15] = [
    "ACDERCtrlr",
    "AlignedDataCtrlr",
    "BatterySwapCtrlr",
    "CHAdeMOCtrlr",
    "DCDERCtrlr",
    "DeviceDataCtrlr",
    "DisplayMessageCtrlr",
    "PaymentCtrlr",
    "ReservationCtrlr",
    "SampledDataCtrlr",
    "SmartChargingCtrlr",
    "TariffCostCtrlr",
    "V2XChargingCtrlr",
    "WebPaymentCtrlr",
    "WebPaymentsCtrlr",
];

/// Looks up a key of OCPP 1.6.
pub(crate) fn of_key(name: &str) -> Name {
    if !is_valid(name) {
        return Name::Invalid;
    }
    if let Some(item) = item_by_key(|key| key.eq_ignore_ascii_case(name)) {
        return Name::Judged(item);
    }
    if is_in(&KEYS, name) {
        return Name::NotJudged;
    }
    let written = Plain::new(name);
    item_by_key(|key| written.resembles(key)).map_or(Name::Vendor, Name::Similar)
}

fn item_by_key(test: impl Fn(&str) -> bool) -> Option<Item> {
    Item::ALL
        .iter()
        .copied()
        .find(|item| item.key().is_some_and(&test))
}

fn item_by_variable(test: impl Fn(&str, &str) -> bool) -> Option<Item> {
    Item::ALL.iter().copied().find(|item| {
        item.variable()
            .is_some_and(|(component, variable)| test(component, variable))
    })
}

/// Looks up a variable of OCPP 2.0.1 or 2.1.
pub(crate) fn of_variable(component: &str, variable: &str) -> Name {
    if !is_valid(component) || !is_valid(variable) {
        return Name::Invalid;
    }
    if let Some(item) = item_by_variable(|first, second| {
        first.eq_ignore_ascii_case(component) && second.eq_ignore_ascii_case(variable)
    }) {
        return Name::Judged(item);
    }
    let others = VARIABLES
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(component))
        .map(|(_, names)| *names);
    let is_known = match others {
        Some(names) => is_in(names, variable) || is_in(&GENERIC, variable),
        None => is_in(&CONTROLLERS, component),
    };
    if is_known {
        return Name::NotJudged;
    }
    let (first, second) = (Plain::new(component), Plain::new(variable));
    let similar =
        item_by_variable(|name, other| first.resembles(name) && second.resembles(other));
    if let Some(item) = similar {
        return Name::Similar(item);
    }
    let controls = component
        .len()
        .checked_sub(5)
        .and_then(|start| component.get(start..))
        .is_some_and(|end| end.eq_ignore_ascii_case("Ctrlr"));
    if others.is_some() || controls {
        Name::Vendor
    } else {
        // A part of the hardware, such as a connector or a meter.
        Name::NotJudged
    }
}

/// Whether a name outside of the judged ones sounds like a secret.
pub(crate) fn sounds_secret(name: &str) -> bool {
    [
        "password",
        "passwd",
        "passphrase",
        "secret",
        "privatekey",
        "private_key",
        "authkey",
        "authorizationkey",
        "pincode",
    ]
    .iter()
    .any(|word| {
        name.as_bytes()
            .windows(word.len())
            .any(|part| part.eq_ignore_ascii_case(word.as_bytes()))
    })
}

fn is_valid(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len()) && name.bytes().all(|byte| (b' '..=b'~').contains(&byte))
}

fn is_in(names: &[&str], name: &str) -> bool {
    names.iter().any(|known| known.eq_ignore_ascii_case(name))
}

/// A name in small letters and without separators.
struct Plain {
    bytes: [u8; MAX_NAME],
    len: usize,
}

impl Plain {
    /// Characters behind the longest allowed name are left out.
    fn new(name: &str) -> Self {
        let mut plain = Self {
            bytes: [0; MAX_NAME],
            len: 0,
        };
        for byte in name.bytes().filter(|byte| !b"-_. ".contains(byte)) {
            if let Some(slot) = plain.bytes.get_mut(plain.len) {
                *slot = byte.to_ascii_lowercase();
                plain.len += 1;
            }
        }
        plain
    }

    fn text(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }

    /// Whether one character more, less or changed, or two swapped ones, make them equal.
    fn resembles(&self, name: &str) -> bool {
        let other = Self::new(name);
        let (a, b) = (self.text(), other.text());
        let start = a.iter().zip(b).take_while(|(x, y)| x == y).count();
        let (a, b) = (
            a.get(start..).unwrap_or_default(),
            b.get(start..).unwrap_or_default(),
        );
        let end = a
            .iter()
            .rev()
            .zip(b.iter().rev())
            .take_while(|(x, y)| x == y)
            .count();
        let a = a.get(..a.len().saturating_sub(end)).unwrap_or_default();
        let b = b.get(..b.len().saturating_sub(end)).unwrap_or_default();
        match (a, b) {
            ([] | [_], [] | [_]) => true,
            ([a0, a1], [b0, b1]) => a0 == b1 && a1 == b0,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        for (name, expected) in [
            ("SecurityProfile", Name::Judged(Item::SecurityProfile)),
            ("securityprofile", Name::Judged(Item::SecurityProfile)),
            ("CpoName", Name::Judged(Item::Organization)),
            ("HeartbeatInterval", Name::NotJudged),
            ("SecurityProfle", Name::Similar(Item::SecurityProfile)),
            ("Security_Profile", Name::Similar(Item::SecurityProfile)),
            ("SecurityPorfile", Name::Similar(Item::SecurityProfile)),
            ("SecurityProfiles", Name::Similar(Item::SecurityProfile)),
            ("SecurityPrfle", Name::Vendor),
            ("AcmeDisplayText", Name::Vendor),
            ("", Name::Invalid),
            ("Security\nProfile", Name::Invalid),
            ("Sicherheitsstufé", Name::Invalid),
        ] {
            assert_eq!(of_key(name), expected, "{name:?}");
        }
        let longest = "x".repeat(MAX_NAME);
        assert_eq!(of_key(&longest), Name::Vendor);
        assert_eq!(of_key(&(longest + "x")), Name::Invalid);
    }

    #[test]
    fn variables() {
        for (component, variable, expected) in [
            ("SecurityCtrlr", "SecurityProfile", Name::Judged(Item::SecurityProfile)),
            ("securityctrlr", "SECURITYPROFILE", Name::Judged(Item::SecurityProfile)),
            ("NetworkConfiguration", "SecurityProfile", Name::Judged(Item::SlotSecurityProfile)),
            ("AuthCacheCtrlr", "Enabled", Name::Judged(Item::Cache)),
            ("AuthCacheCtrlr", "Available", Name::NotJudged),
            ("LocalAuthListCtrlr", "Entries", Name::NotJudged),
            ("SmartChargingCtrlr", "Enabled", Name::NotJudged),
            ("Connector", "PlugRetentionLock", Name::NotJudged),
            ("AuthCtrl", "Enabled", Name::Similar(Item::Authorization)),
            ("AuthCtrlr", "Enable", Name::Similar(Item::Authorization)),
            ("AuthCtrlr", "AcmeMode", Name::Vendor),
            ("AcmeCtrlr", "Mode", Name::Vendor),
            ("SecurityCtrlr", "", Name::Invalid),
        ] {
            assert_eq!(of_variable(component, variable), expected, "{component}.{variable}");
        }
    }

    #[test]
    fn no_known_name_is_taken_for_another_one() {
        for name in KEYS {
            assert_eq!(of_key(name), Name::NotJudged, "{name}");
        }
        for (component, names) in VARIABLES {
            for name in names {
                assert_eq!(of_variable(component, name), Name::NotJudged, "{component}.{name}");
            }
        }
        for item in Item::ALL {
            if let Some(key) = item.key() {
                assert_eq!(of_key(key), Name::Judged(*item));
            }
            if let Some((component, variable)) = item.variable() {
                assert_eq!(of_variable(component, variable), Name::Judged(*item));
            }
        }
    }

    #[test]
    fn secrets_by_name() {
        assert!(sounds_secret("AcmeWifiPassword"));
        assert!(sounds_secret("SECRET"));
        assert!(!sounds_secret("AcmeWifiName"));
        assert!(!sounds_secret(""));
    }
}
