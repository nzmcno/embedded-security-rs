//! Files, sections and keys of BlueZ.

use core::fmt;

/// Which of the files the text comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigFile {
    /// `main.conf`, the general settings of `bluetoothd`.
    Main,
    /// `input.conf`, for keyboards, mice and other input devices.
    Input,
    /// `network.conf`, for network connections over Bluetooth.
    Network,
}

impl ConfigFile {
    /// The usual name of the file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Main => "main.conf",
            Self::Input => "input.conf",
            Self::Network => "network.conf",
        }
    }
}

/// A setting that is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Key {
    /// How long a device stays visible after it was made discoverable.
    DiscoverableTimeout,
    /// Pairing without a program that asks the user.
    AlwaysPairable,
    /// How long pairing stays possible.
    PairableTimeout,
    /// What happens if a paired device pairs again without confirmation.
    JustWorksRepairing,
    /// Changing addresses for Bluetooth LE.
    Privacy,
    /// Secure Connections.
    SecureConnections,
    /// Whether debug keys are kept.
    DebugKeys,
    /// Bluetooth Classic, LE or both.
    ControllerMode,
    /// Experimental interfaces of D-Bus.
    Experimental,
    /// Experimental features of the kernel.
    KernelExperimental,
    /// Test interfaces.
    Testing,
    /// Least size of the encryption key for protected GATT characteristics.
    KeySize,
    /// Access of local programs to services that BlueZ uses itself.
    ExportClaimedServices,
    /// `Security` in `[GATT]`: a fixed security level.
    GattSecurity,
    /// `Encryption` in `[CSIS]`: whether the key of a device set is encrypted.
    SetEncryption,
    /// Whether controllers are switched on at the start.
    AutoEnable,
    /// Whether Classic input devices have to be bonded.
    ClassicBondedOnly,
    /// Whether LE input devices are paired automatically.
    LeAutoSecurity,
    /// Network connections without encryption.
    DisableSecurity,
}

impl Key {
    pub(crate) const COUNT: usize = 19;

    /// In the order of the variants, so that `key as usize` is the index.
    pub(crate) const ALL: [Self; Self::COUNT] = [
        Self::DiscoverableTimeout,
        Self::AlwaysPairable,
        Self::PairableTimeout,
        Self::JustWorksRepairing,
        Self::Privacy,
        Self::SecureConnections,
        Self::DebugKeys,
        Self::ControllerMode,
        Self::Experimental,
        Self::KernelExperimental,
        Self::Testing,
        Self::KeySize,
        Self::ExportClaimedServices,
        Self::GattSecurity,
        Self::SetEncryption,
        Self::AutoEnable,
        Self::ClassicBondedOnly,
        Self::LeAutoSecurity,
        Self::DisableSecurity,
    ];

    /// The name as it has to be written in the file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DiscoverableTimeout => "DiscoverableTimeout",
            Self::AlwaysPairable => "AlwaysPairable",
            Self::PairableTimeout => "PairableTimeout",
            Self::JustWorksRepairing => "JustWorksRepairing",
            Self::Privacy => "Privacy",
            Self::SecureConnections => "SecureConnections",
            Self::DebugKeys => "DebugKeys",
            Self::ControllerMode => "ControllerMode",
            Self::Experimental => "Experimental",
            Self::KernelExperimental => "KernelExperimental",
            Self::Testing => "Testing",
            Self::KeySize => "KeySize",
            Self::ExportClaimedServices => "ExportClaimedServices",
            Self::GattSecurity => "Security",
            Self::SetEncryption => "Encryption",
            Self::AutoEnable => "AutoEnable",
            Self::ClassicBondedOnly => "ClassicBondedOnly",
            Self::LeAutoSecurity => "LEAutoSecurity",
            Self::DisableSecurity => "DisableSecurity",
        }
    }

    /// The file that the setting belongs to.
    #[must_use]
    pub const fn file(self) -> ConfigFile {
        match self {
            Self::ClassicBondedOnly | Self::LeAutoSecurity => ConfigFile::Input,
            Self::DisableSecurity => ConfigFile::Network,
            _ => ConfigFile::Main,
        }
    }

    /// The section that the setting belongs to, without brackets.
    #[must_use]
    pub const fn section(self) -> &'static str {
        match self {
            Self::KeySize | Self::ExportClaimedServices | Self::GattSecurity => "GATT",
            Self::SetEncryption => "CSIS",
            Self::AutoEnable => "Policy",
            _ => "General",
        }
    }

    /// Whether BlueZ 5.`release` reads the setting.
    pub(crate) const fn is_known_in(self, release: u8) -> bool {
        let since = match self {
            Self::DiscoverableTimeout
            | Self::PairableTimeout
            | Self::DebugKeys
            | Self::DisableSecurity => 0,
            Self::AlwaysPairable => 22,
            Self::ControllerMode => 25,
            Self::AutoEnable => 35,
            Self::Privacy => 43,
            Self::KeySize => 51,
            Self::JustWorksRepairing | Self::ClassicBondedOnly => 54,
            Self::LeAutoSecurity => 55,
            Self::Experimental => 59,
            Self::KernelExperimental => 65,
            Self::SecureConnections | Self::SetEncryption => 67,
            Self::Testing => 76,
            Self::ExportClaimedServices => 80,
            Self::GattSecurity => 87,
        };
        let was_missing = matches!(self, Self::AlwaysPairable) && matches!(release, 47..=50);
        release >= since && !was_missing
    }
}

impl fmt::Display for Key {
    /// For example `[General] Privacy`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.section(), self.name())
    }
}

/// A section, and the keys in it that BlueZ reads and this crate does not judge.
pub(crate) struct Section {
    file: ConfigFile,
    pub(crate) name: &'static str,
    unjudged: &'static [&'static str],
}

impl Section {
    pub(crate) fn find(file: ConfigFile, name: &[u8]) -> Option<&'static Self> {
        SECTIONS
            .iter()
            .find(|section| section.file == file && section.name.as_bytes() == name)
    }

    pub(crate) fn has_judged(&self, key: Key) -> bool {
        self.file == key.file() && self.name == key.section()
    }

    pub(crate) fn has_unjudged(&self, name: &[u8]) -> bool {
        self.unjudged.iter().any(|key| key.as_bytes() == name)
    }
}

/// The sections up to 5.88.
static SECTIONS: [Section; 12] = [
    Section {
        file: ConfigFile::Main,
        name: "General",
        unjudged: &[
            "Name",
            "Class",
            "DeviceID",
            "ReverseServiceDiscovery",
            "NameResolving",
            "MaxControllers",
            "MultiProfile",
            "FastConnectable",
            "TemporaryTimeout",
            "RefreshDiscovery",
            "RemoteNameRequestRetryDelay",
            "FilterDiscoverable",
            // Up to 5.47.
            "AutoConnectTimeout",
        ],
    },
    Section {
        file: ConfigFile::Main,
        name: "BR",
        unjudged: &[
            "PageScanType",
            "PageScanInterval",
            "PageScanWindow",
            "InquiryScanType",
            "InquiryScanInterval",
            "InquiryScanWindow",
            "LinkSupervisionTimeout",
            "PageTimeout",
            "IdleTimeout",
            "MinSniffInterval",
            "MaxSniffInterval",
        ],
    },
    Section {
        file: ConfigFile::Main,
        name: "LE",
        unjudged: &[
            "CentralAddressResolution",
            "MinAdvertisementInterval",
            "MaxAdvertisementInterval",
            "MultiAdvertisementRotationInterval",
            "ScanIntervalAutoConnect",
            "ScanWindowAutoConnect",
            "ScanIntervalSuspend",
            "ScanWindowSuspend",
            "ScanIntervalDiscovery",
            "ScanWindowDiscovery",
            "ScanIntervalAdvMonitor",
            "ScanWindowAdvMonitor",
            "ScanIntervalConnect",
            "ScanWindowConnect",
            "MinConnectionInterval",
            "MaxConnectionInterval",
            "ConnectionLatency",
            "ConnectionSupervisionTimeout",
            "Autoconnecttimeout",
            "AdvMonAllowlistScanDuration",
            "AdvMonNoFilterScanDuration",
            "EnableAdvMonInterleaveScan",
        ],
    },
    Section {
        file: ConfigFile::Main,
        name: "GATT",
        unjudged: &["Cache", "ExchangeMTU", "Channels", "Client", "NotifyMultiple"],
    },
    Section {
        file: ConfigFile::Main,
        name: "CSIS",
        unjudged: &["SIRK", "Size", "Rank"],
    },
    Section {
        file: ConfigFile::Main,
        name: "AVDTP",
        unjudged: &["SessionMode", "StreamMode"],
    },
    Section {
        file: ConfigFile::Main,
        name: "AVRCP",
        unjudged: &["VolumeWithoutTarget", "VolumeCategory"],
    },
    Section {
        file: ConfigFile::Main,
        name: "ChannelSounding",
        unjudged: &["Role", "CsSyncAntennaSel", "MaxTxPower", "OndemandRanging"],
    },
    Section {
        file: ConfigFile::Main,
        name: "Policy",
        unjudged: &[
            "ReconnectUUIDs",
            "ReconnectAttempts",
            "ReconnectIntervals",
            "ResumeDelay",
        ],
    },
    Section {
        file: ConfigFile::Main,
        name: "AdvMon",
        unjudged: &["RSSISamplingPeriod"],
    },
    Section {
        file: ConfigFile::Input,
        name: "General",
        unjudged: &["IdleTimeout", "UserspaceHID"],
    },
    Section {
        file: ConfigFile::Network,
        name: "General",
        unjudged: &[],
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn order_of_keys() {
        for (index, key) in Key::ALL.iter().enumerate() {
            assert_eq!(*key as usize, index);
        }
    }

    #[test]
    fn every_key_has_a_section() {
        for key in Key::ALL {
            let section = Section::find(key.file(), key.section().as_bytes()).unwrap();
            assert!(section.has_judged(key), "{key}");
            assert!(!section.has_unjudged(key.name().as_bytes()), "{key}");
        }
    }

    #[test]
    fn first_releases() {
        let known = |key: Key| (0..=100).filter(|release| key.is_known_in(*release)).count();
        // 22 to 46, and 51 to 100.
        assert_eq!(known(Key::AlwaysPairable), 25 + 50);
        assert_eq!(known(Key::DebugKeys), 101);
        assert_eq!(known(Key::ClassicBondedOnly), 47);
        assert!(!Key::Privacy.is_known_in(42));
        assert!(Key::Privacy.is_known_in(43));
    }

    #[test]
    fn names() {
        assert_eq!(Key::Privacy.to_string(), "[General] Privacy");
        assert_eq!(Key::GattSecurity.to_string(), "[GATT] Security");
        assert_eq!(Key::ClassicBondedOnly.file().name(), "input.conf");
        assert!(Section::find(ConfigFile::Main, b"general").is_none());
        assert!(Section::find(ConfigFile::Input, b"GATT").is_none());
    }
}
