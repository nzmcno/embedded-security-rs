//! The settings that this crate knows, with form, place and first version.
//!
//! The list comes from documentation and is not complete for `swupdate.cfg`. See
//! the README.

use core::fmt;

use crate::setup::SwupdateVersion;
use crate::text::Text;

/// What a value has to look like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// A string that is not empty.
    Text,
    /// `true` or `false`.
    Flag,
    /// An integer.
    Number,
    /// A string with a version that can be compared.
    Release,
    /// A group, a list or an array.
    Block,
    /// Judged where it is used, or not at all.
    Any,
}

/// Where a setting belongs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    Globals,
    /// `suricatta`, also with the settings of its modules.
    Suricatta,
    /// `gservice`
    General,
    /// `thingsboard`
    Thingsboard,
    Download,
    Delta,
    Webserver,
    /// An entry of `update-types`.
    UpdateType,
    /// Outside of all sections.
    Top,
    /// `software`, a board, a collection or a mode in `sw-description`.
    Software,
    /// An entry of `images`, `files`, `scripts`, `partitions`, `bootenv`, `vars`.
    Part,
}

impl Section {
    const fn bit(self) -> u16 {
        1 << (self as u16)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Entry {
    pub setting: Setting,
    name: &'static str,
    pub form: Form,
    sections: u16,
    /// The first version, if the release notes name it.
    pub first: Option<SwupdateVersion>,
}

const fn since(year: u16, month: u8) -> Option<SwupdateVersion> {
    Some(SwupdateVersion::new(year, month, 0))
}

macro_rules! settings {
    ($($setting:ident $name:literal $form:ident [$($section:ident)+] $first:expr;)+) => {
        /// A setting of `swupdate.cfg` or an attribute of `sw-description`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Setting {
            $(#[doc = concat!("`", $name, "`")] $setting,)+
        }

        const ENTRIES: &[Entry] = &[
            $(Entry {
                setting: Setting::$setting,
                name: $name,
                form: Form::$form,
                sections: $(Section::$section.bit())|+,
                first: $first,
            },)+
        ];

        impl Setting {
            /// The name, as it stands in the file.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$setting => $name,)+
                }
            }
        }
    };
}

settings! {
    // globals
    Verbose "verbose" Flag [Globals] None;
    Loglevel "loglevel" Number [Globals Suricatta Download Webserver] None;
    Syslog "syslog" Flag [Globals] None;
    Bootloader "bootloader" Text [Globals] None;
    PublicKeyFile "public-key-file" Text [Globals] None;
    CaPath "ca-path" Text [Globals] None;
    CertPurpose "cert-purpose" Text [Globals] None;
    ForcedSignerName "forced-signer-name" Text [Globals] None;
    CrlPath "crl-path" Text [Globals] since(2026, 12);
    CrlCheckAll "crl-check-all" Flag [Globals] since(2026, 12);
    DigestProvider "digest-provider" Text [Globals] None;
    GpgHomeDir "gpg-home-dir" Text [Globals] None;
    GpgmeProtocol "gpgme-protocol" Text [Globals] None;
    AesKeyFile "aes-key-file" Text [Globals] None;
    DecryptionKey "decryption-key" Text [Globals] since(2025, 12);
    Preupdatecmd "preupdatecmd" Text [Globals UpdateType] None;
    Postupdatecmd "postupdatecmd" Text [Globals UpdateType] None;
    NoDowngrading "no-downgrading" Release [Globals UpdateType] None;
    MaxVersion "max-version" Release [Globals UpdateType] None;
    NoReinstalling "no-reinstalling" Release [Globals UpdateType] None;
    UpdateTypeRequired "update-type-required" Flag [Globals] since(2025, 12);
    UpdateTypes "update-types" Block [Top] since(2025, 12);
    FwenvConfigLocation "fwenv-config-location" Text [Globals] None;
    NamespaceVars "namespace-vars" Text [Globals] None;
    Userid "userid" Number [Globals Suricatta Download Delta Webserver] None;
    Groupid "groupid" Number [Globals Suricatta Download Delta Webserver] None;
    Processes "processes" Block [Top] None;

    // Connections to a server
    Url "url" Text [Suricatta General Thingsboard Download Delta] None;
    Logurl "logurl" Text [General] None;
    Nocheckcert "nocheckcert" Flag [Suricatta General Thingsboard Download Delta] None;
    Cafile "cafile" Text [Suricatta General Thingsboard Download Delta] None;
    Sslkey "sslkey" Text [Suricatta General Thingsboard Download Delta] None;
    Sslcert "sslcert" Text [Suricatta General Thingsboard Download Delta] None;
    Sslkeypassword "sslkeypassword" Text [Suricatta General Thingsboard Download Delta] None;
    Ciphers "ciphers" Text [Suricatta General Thingsboard Download Delta] None;
    TlsGroup "tls_group" Text [Suricatta General Thingsboard Download Delta] since(2026, 12);
    Proxy "proxy" Text [Suricatta General Thingsboard Download Delta] None;
    Interface "interface" Text [Suricatta General Thingsboard Download Delta] None;
    MaxDownloadSpeed "max-download-speed" Text [Suricatta General Thingsboard Download Delta] None;
    ApiKeyHeader "api_key_header" Text [Suricatta General Thingsboard Download Delta] None;
    ApiKey "api_key" Text [Suricatta General Thingsboard Download Delta] None;
    Authentication "authentication" Text [Download] None;
    Retry "retry" Number [Suricatta General Thingsboard Download Delta] None;
    Retries "retries" Number [Suricatta General Thingsboard Download Delta] None;
    Retrywait "retrywait" Number [Suricatta General Thingsboard Download Delta] None;
    Polldelay "polldelay" Number [Suricatta General Thingsboard] None;
    Logevent "logevent" Block [General] None;
    SelinuxContext "selinux-context" Text [Suricatta Download Webserver] since(2026, 12);

    // suricatta
    Enable "enable" Flag [Suricatta] None;
    Server "server" Text [Suricatta] None;
    Tenant "tenant" Text [Suricatta] None;
    Id "id" Any [Suricatta] None;
    Targettoken "targettoken" Text [Suricatta] None;
    Gatewaytoken "gatewaytoken" Text [Suricatta] None;
    TenantToken "tenant_token" Text [Suricatta] None;
    DeviceType "device_type" Text [Suricatta] None;
    PrivateKey "private_key" Text [Suricatta] None;
    KeyType "key_type" Text [Suricatta] None;
    ArtifactName "artifact_name" Text [Suricatta] None;
    IdentityScript "identity_script" Text [Suricatta] None;
    InventoryScript "inventory_script" Text [Suricatta] None;
    InventoryInterval "inventory_interval" Number [Suricatta] None;
    AbortCheckInterval "abort_check_interval" Number [Suricatta] None;
    PayloadType "payload_type" Text [Suricatta] None;

    // webserver
    DocumentRoot "document-root" Text [Webserver] None;
    Port "port" Any [Webserver] None;
    Timeout "timeout" Number [Webserver Download] None;
    Api "api" Number [Webserver] None;
    GlobalAuthFile "global-auth-file" Text [Webserver] None;
    AuthDomain "auth-domain" Text [Webserver] None;
    AllowedOrigin "allowed-origin" Text [Webserver] since(2026, 12);

    // sw-description, shared by all parts
    Version "version" Text [Software Part Thingsboard] None;
    Description "description" Any [Software] None;
    HardwareCompatibility "hardware-compatibility" Block [Software] None;
    UpdateType "update-type" Text [Software] since(2025, 12);
    Reboot "reboot" Any [Software UpdateType] None;
    EmbeddedScript "embedded-script" Text [Software] None;
    TransactionMarker "bootloader_transaction_marker" Flag [Software] None;
    StateMarker "bootloader_state_marker" Flag [Software] None;
    Output "output" Any [Software] None;

    // sw-description, one part
    Name "name" Text [Part UpdateType] None;
    Filename "filename" Text [Part] None;
    Type "type" Text [Part] None;
    Sha256 "sha256" Any [Part] None;
    Device "device" Text [Part] None;
    Volume "volume" Text [Part] None;
    Mtdname "mtdname" Text [Part] None;
    Ubipartition "ubipartition" Text [Part] None;
    Path "path" Text [Part] None;
    Filesystem "filesystem" Text [Part] None;
    Offset "offset" Any [Part] None;
    Size "size" Any [Part] None;
    Data "data" Any [Part] None;
    Compressed "compressed" Any [Part] None;
    Encrypted "encrypted" Any [Part] None;
    AesKey "aes-key" Text [Part] None;
    Ivt "ivt" Text [Part] None;
    InstalledDirectly "installed-directly" Flag [Part] None;
    InstallIfDifferent "install-if-different" Flag [Part] None;
    InstallIfHigher "install-if-higher" Flag [Part] None;
    InstallIfHashDifferent "install-if-hash-different" Flag [Part] since(2026, 12);
    PreserveAttributes "preserve-attributes" Flag [Part] None;
    Hook "hook" Text [Part] None;
    Preinstall "preinstall" Text [Part] None;
    Postinstall "postinstall" Text [Part] None;
    Value "value" Any [Part] None;
    Namespace "namespace" Text [Part Suricatta] since(2026, 12);
    Title "title" Text [Thingsboard] None;
}

/// Number of settings. `Setting as usize` is below it.
pub(crate) const COUNT: usize = ENTRIES.len();

impl fmt::Display for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The setting with this name in this section.
pub(crate) fn find(name: Text<'_>, section: Section) -> Option<&'static Entry> {
    ENTRIES
        .iter()
        .find(|entry| entry.sections & section.bit() != 0 && name.is(entry.name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Style;

    fn setting(name: &str, section: Section) -> Option<Setting> {
        let name = Text::new(name.as_bytes(), Style::Bare);
        find(name, section).map(|entry| entry.setting)
    }

    #[test]
    fn places_match_and_names_are_unique() {
        for (index, entry) in ENTRIES.iter().enumerate() {
            assert_eq!(entry.setting as usize, index);
            assert_eq!(entry.setting.name(), entry.name);
            assert!(entry.sections != 0);
            let same = ENTRIES.iter().filter(|other| other.name == entry.name);
            assert_eq!(same.count(), 1, "{}", entry.name);
        }
    }

    #[test]
    fn names_belong_to_a_section_and_have_a_case() {
        let key = Some(Setting::PublicKeyFile);
        assert_eq!(setting("public-key-file", Section::Globals), key);
        assert_eq!(setting("public-key-file", Section::Suricatta), None);
        assert_eq!(setting("Public-key-file", Section::Globals), None);
        assert_eq!(setting("public_key_file", Section::Globals), None);
        assert_eq!(setting("url", Section::Delta), Some(Setting::Url));
        assert_eq!(setting("url", Section::Webserver), None);
        assert_eq!(setting("", Section::Part), None);
        assert_eq!(setting("version", Section::Software), Some(Setting::Version));
        assert_eq!(setting("version", Section::Part), Some(Setting::Version));
    }
}
