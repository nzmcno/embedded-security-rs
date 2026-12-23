//! Groups and keys of `system.conf` and of the manifest.

use core::fmt;

use crate::version::RaucVersion;

/// A group, or a kind of groups.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    System,
    Keyring,
    Casync,
    Streaming,
    Encryption,
    Autoinstall,
    Handlers,
    Update,
    Bundle,
    Handler,
    Hooks,
    // The groups below have a name behind the first dot.
    Slot,
    Artifacts,
    Log,
    Image,
}

/// Number of sections that exist once.
pub(crate) const FIXED_SECTIONS: usize = Section::Slot as usize;

impl Section {
    pub(crate) const fn is_fixed(self) -> bool {
        (self as usize) < FIXED_SECTIONS
    }

    /// The first version that knows it. 0.0.0 if it is older than 1.0.
    const fn since(self) -> RaucVersion {
        let minor = match self {
            Self::Bundle => 5,
            Self::Streaming | Self::Encryption => 7,
            Self::Log => 11,
            Self::Artifacts => 13,
            _ => return RaucVersion::new(0, 0, 0),
        };
        RaucVersion::new(1, minor, 0)
    }

    const fn label(self) -> &'static str {
        match self {
            Self::System => "[system]",
            Self::Keyring => "[keyring]",
            Self::Casync => "[casync]",
            Self::Streaming => "[streaming]",
            Self::Encryption => "[encryption]",
            Self::Autoinstall => "[autoinstall]",
            Self::Handlers => "[handlers]",
            Self::Update => "[update]",
            Self::Bundle => "[bundle]",
            Self::Handler => "[handler]",
            Self::Hooks => "[hooks]",
            Self::Slot => "[slot.*]",
            Self::Artifacts => "[artifacts.*]",
            Self::Log => "[log.*]",
            Self::Image => "[image.*]",
        }
    }
}

/// How RAUC reads a value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// Text. An empty one counts like a missing key.
    Text,
    /// Text. RAUC refuses the file if it is empty.
    Filled,
    /// Texts separated by semicolons.
    List,
    /// `true`, `false`, `1` or `0`.
    Flag,
    /// A number that is not negative.
    Number,
    /// A number without a sign or a unit.
    Size,
    /// The same, but not zero.
    Positive,
}

/// The two kinds of files.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileKind {
    System,
    Manifest,
}

/// What a group name means.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Group {
    Known(Section),
    /// The first part is known, but the name has too few or too many parts.
    BadName,
    /// Its content is not judged. Known from this version on.
    Free(RaucVersion),
    Unknown,
}

impl Group {
    pub(crate) fn classify(kind: FileKind, name: &[u8]) -> Self {
        let dots = name.iter().filter(|byte| **byte == b'.').count();
        let first = name.split(|byte| *byte == b'.').next().unwrap_or_default();
        let with_dots = |expected: usize, section| {
            if dots == expected {
                Self::Known(section)
            } else {
                Self::BadName
            }
        };
        match kind {
            FileKind::System => match name {
                b"system" => Self::Known(Section::System),
                b"keyring" => Self::Known(Section::Keyring),
                b"casync" => Self::Known(Section::Casync),
                b"streaming" => Self::Known(Section::Streaming),
                b"encryption" => Self::Known(Section::Encryption),
                b"autoinstall" => Self::Known(Section::Autoinstall),
                b"handlers" => Self::Known(Section::Handlers),
                _ => match first {
                    b"slot" => with_dots(2, Section::Slot),
                    b"artifacts" => with_dots(1, Section::Artifacts),
                    b"log" if dots > 0 => Self::Known(Section::Log),
                    _ => Self::Unknown,
                },
            },
            FileKind::Manifest => match name {
                b"update" => Self::Known(Section::Update),
                b"bundle" => Self::Known(Section::Bundle),
                b"handler" => Self::Known(Section::Handler),
                b"hooks" => Self::Known(Section::Hooks),
                b"rollout" => Self::Free(RaucVersion::new(1, 14, 0)),
                _ => match first {
                    b"image" if dots > 0 => Self::Known(Section::Image),
                    b"meta" if dots == 1 => Self::Free(RaucVersion::new(1, 8, 0)),
                    b"meta" if dots > 1 => Self::BadName,
                    _ => Self::Unknown,
                },
            },
        }
    }

    /// The first version that knows it.
    pub(crate) const fn since(self) -> RaucVersion {
        match self {
            Self::Known(section) => section.since(),
            Self::Free(version) => version,
            Self::BadName | Self::Unknown => RaucVersion::new(0, 0, 0),
        }
    }
}

struct Info {
    section: Section,
    name: &'static str,
    since: RaucVersion,
    form: Form,
}

macro_rules! keys {
    ($($key:ident: $section:ident $name:literal $major:literal $minor:literal $form:ident,)+) => {
        /// A key that RAUC 1.15.2 knows. `Display` gives its group and its name.
        ///
        /// Which version introduced a key was read from the releases from 1.0 on.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[allow(missing_docs)] // The names are those of the RAUC reference.
        #[non_exhaustive]
        pub enum Key {
            $($key,)+
        }

        impl Key {
            /// All of them, in the order of their numbers.
            pub(crate) const ALL: &'static [Self] = &[$(Self::$key,)+];

            const fn info(self) -> Info {
                match self {
                    $(Self::$key => Info {
                        section: Section::$section,
                        name: $name,
                        since: RaucVersion::new($major, $minor, 0),
                        form: Form::$form,
                    },)+
                }
            }
        }
    };
}

// Keys of groups that exist once come first. The others follow group by group.
keys! {
    Compatible: System "compatible" 0 0 Filled,
    Bootloader: System "bootloader" 0 0 Text,
    MinBundleVersion: System "min-bundle-version" 1 12 Filled,
    BareboxStatename: System "barebox-statename" 0 0 Text,
    BareboxDtbpath: System "barebox-dtbpath" 1 6 Text,
    Grubenv: System "grubenv" 0 0 Text,
    EfiUseBootnext: System "efi-use-bootnext" 1 1 Flag,
    BootAttempts: System "boot-attempts" 1 6 Number,
    BootAttemptsPrimary: System "boot-attempts-primary" 1 6 Number,
    MaxBundleDownloadSize: System "max-bundle-download-size" 1 0 Positive,
    MaxBundleSignatureSize: System "max-bundle-signature-size" 1 14 Positive,
    Mountprefix: System "mountprefix" 0 0 Text,
    ActivateInstalled: System "activate-installed" 0 0 Flag,
    VariantDtb: System "variant-dtb" 0 0 Flag,
    VariantFile: System "variant-file" 0 0 Filled,
    VariantName: System "variant-name" 0 0 Filled,
    PreventLateFallback: System "prevent-late-fallback" 1 14 Flag,
    DataDirectory: System "data-directory" 1 8 Filled,
    Statusfile: System "statusfile" 0 0 Filled,
    BundleFormats: System "bundle-formats" 1 5 Filled,
    PerformPreCheck: System "perform-pre-check" 1 10 Flag,
    KeyringPath: Keyring "path" 0 0 Text,
    KeyringDirectory: Keyring "directory" 1 1 Text,
    CheckCrl: Keyring "check-crl" 1 3 Flag,
    AllowPartialChain: Keyring "allow-partial-chain" 1 7 Flag,
    UseBundleSigningTime: Keyring "use-bundle-signing-time" 1 0 Flag,
    CheckPurpose: Keyring "check-purpose" 1 3 Filled,
    AllowedSignerCns: Keyring "allowed-signer-cns" 1 15 List,
    CasyncStorepath: Casync "storepath" 0 0 Text,
    CasyncTmppath: Casync "tmppath" 1 2 Text,
    CasyncInstallArgs: Casync "install-args" 1 8 Text,
    CasyncUseDesync: Casync "use-desync" 1 8 Flag,
    SandboxUser: Streaming "sandbox-user" 1 7 Text,
    TlsCert: Streaming "tls-cert" 1 7 Text,
    TlsKey: Streaming "tls-key" 1 7 Text,
    TlsCa: Streaming "tls-ca" 1 7 Text,
    SendHeaders: Streaming "send-headers" 1 11 List,
    EncryptionKey: Encryption "key" 1 7 Text,
    EncryptionCert: Encryption "cert" 1 7 Text,
    AutoinstallPath: Autoinstall "path" 0 0 Text,
    SystemInfoHandler: Handlers "system-info" 0 0 Text,
    PreInstallHandler: Handlers "pre-install" 0 0 Text,
    PostInstallHandler: Handlers "post-install" 0 0 Text,
    BootloaderCustomBackend: Handlers "bootloader-custom-backend" 1 4 Text,
    UpdateCompatible: Update "compatible" 0 0 Filled,
    UpdateVersion: Update "version" 0 0 Text,
    UpdateDescription: Update "description" 0 0 Text,
    UpdateBuild: Update "build" 0 0 Text,
    MinRaucVersion: Update "min-rauc-version" 1 14 Text,
    BundleFormat: Bundle "format" 1 5 Text,
    VerityHash: Bundle "verity-hash" 1 5 Text,
    VeritySalt: Bundle "verity-salt" 1 5 Text,
    VeritySize: Bundle "verity-size" 1 5 Size,
    CryptKey: Bundle "crypt-key" 1 7 Text,
    HandlerFilename: Handler "filename" 0 0 Text,
    HandlerArgs: Handler "args" 0 0 Text,
    HooksFilename: Hooks "filename" 0 0 Text,
    HooksHooks: Hooks "hooks" 0 0 List,
    SlotDescription: Slot "description" 0 0 Text,
    SlotDevice: Slot "device" 0 0 Filled,
    SlotType: Slot "type" 0 0 Text,
    SlotExtraMkfsOpts: Slot "extra-mkfs-opts" 1 12 Text,
    SlotBootname: Slot "bootname" 0 0 Text,
    SlotParent: Slot "parent" 0 0 Text,
    SlotAllowMounted: Slot "allow-mounted" 1 3 Flag,
    SlotReadonly: Slot "readonly" 0 0 Flag,
    SlotInstallSame: Slot "install-same" 1 2 Flag,
    SlotForceInstallSame: Slot "force-install-same" 1 0 Flag,
    SlotIgnoreChecksum: Slot "ignore-checksum" 0 0 Flag,
    SlotExtraMountOpts: Slot "extra-mount-opts" 1 0 Text,
    SlotResize: Slot "resize" 1 1 Flag,
    SlotRegionStart: Slot "region-start" 1 2 Filled,
    SlotRegionSize: Slot "region-size" 1 2 Filled,
    SlotSizeLimit: Slot "size-limit" 1 15 Filled,
    ArtifactsDescription: Artifacts "description" 1 13 Text,
    ArtifactsPath: Artifacts "path" 1 13 Filled,
    ArtifactsType: Artifacts "type" 1 13 Filled,
    ArtifactsParentClass: Artifacts "parent-class" 1 13 Text,
    LogFilename: Log "filename" 1 11 Filled,
    LogFormat: Log "format" 1 11 Filled,
    LogEvents: Log "events" 1 11 List,
    LogMaxSize: Log "max-size" 1 11 Filled,
    LogMaxFiles: Log "max-files" 1 11 Number,
    ImageSha256: Image "sha256" 0 0 Text,
    ImageSize: Image "size" 0 0 Size,
    ImageHooks: Image "hooks" 0 0 List,
    ImageFilename: Image "filename" 0 0 Filled,
    ImageType: Image "type" 1 15 Filled,
    ImageVersion: Image "version" 1 11 Text,
    ImageDescription: Image "description" 1 11 Text,
    ImageBuild: Image "build" 1 11 Text,
    ImageAdaptive: Image "adaptive" 1 8 List,
    ImageConvert: Image "convert" 1 13 List,
    ImageConverted: Image "converted" 1 13 List,
}

/// Number of keys in groups that exist once.
pub(crate) const FIXED_KEYS: usize = Key::SlotDescription as usize;

/// The largest number of keys of one group with a name. Those of a slot are most.
pub(crate) const NAMED_KEYS: usize = Key::ArtifactsDescription as usize - FIXED_KEYS;

impl Key {
    /// The key with this name in a group.
    pub(crate) fn find(section: Section, name: &[u8]) -> Option<Self> {
        Self::ALL.iter().copied().find(|key| {
            let info = key.info();
            info.section == section && info.name.as_bytes() == name
        })
    }

    pub(crate) const fn section(self) -> Section {
        self.info().section
    }

    pub(crate) const fn since(self) -> RaucVersion {
        self.info().since
    }

    pub(crate) const fn form(self) -> Form {
        self.info().form
    }

    /// Its place among the keys of its group, or among all fixed keys.
    pub(crate) const fn index(self) -> usize {
        let first = match self.section() {
            Section::Slot => Self::SlotDescription,
            Section::Artifacts => Self::ArtifactsDescription,
            Section::Log => Self::LogFilename,
            Section::Image => Self::ImageSha256,
            _ => return self as usize,
        };
        self as usize - first as usize
    }
}

impl fmt::Display for Key {
    /// For example `[keyring] check-crl`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let info = self.info();
        write!(f, "{} {}", info.section.label(), info.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn places_are_unique_and_fit() {
        for (number, key) in Key::ALL.iter().enumerate() {
            assert_eq!(*key as usize, number);
            let is_fixed = key.section().is_fixed();
            assert_eq!(is_fixed, number < FIXED_KEYS, "{key}");
            let limit = if is_fixed { FIXED_KEYS } else { NAMED_KEYS };
            assert!(key.index() < limit, "{key}");
            for other in &Key::ALL[..number] {
                let is_same_group = key.section() == other.section();
                assert!(!is_same_group || key.index() != other.index(), "{key}");
            }
        }
        assert_eq!((FIXED_KEYS, NAMED_KEYS), (58, 16));
    }

    #[test]
    fn names() {
        for key in Key::ALL {
            let info = key.info();
            assert_eq!(Key::find(info.section, info.name.as_bytes()), Some(*key));
            assert!(key.since() >= info.section.since(), "{key}");
        }
        assert_eq!(Key::find(Section::System, b"path"), None);
        assert_eq!(Key::find(Section::Keyring, b"Path"), None);
        assert_eq!(Key::CheckCrl.to_string(), "[keyring] check-crl");
        assert_eq!(Key::SlotDevice.to_string(), "[slot.*] device");
    }

    #[test]
    fn groups() {
        let system = |name: &str| Group::classify(FileKind::System, name.as_bytes());
        assert!(system("system") == Group::Known(Section::System));
        assert!(system("slot.rootfs.0") == Group::Known(Section::Slot));
        assert!(system("slot..") == Group::Known(Section::Slot));
        assert!(system("artifacts.a") == Group::Known(Section::Artifacts));
        assert!(system("log.a.b") == Group::Known(Section::Log));
        for name in ["slot", "slot.rootfs", "slot.rootfs.0.1", "artifacts", "artifacts.a.b"] {
            assert!(system(name) == Group::BadName, "{name}");
        }
        for name in ["log", "System", "slots.a.0", "update", "polling"] {
            assert!(system(name) == Group::Unknown, "{name}");
        }

        let manifest = |name: &str| Group::classify(FileKind::Manifest, name.as_bytes());
        assert!(manifest("update") == Group::Known(Section::Update));
        assert!(manifest("image.rootfs.v2") == Group::Known(Section::Image));
        assert!(manifest("meta.a") == Group::Free(RaucVersion::new(1, 8, 0)));
        assert!(manifest("meta.a.b") == Group::BadName);
        for name in ["system", "image", "meta"] {
            assert!(manifest(name) == Group::Unknown, "{name}");
        }
    }
}
