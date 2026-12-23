//! The settings that this crate knows, with form, place and first version.
//!
//! The names of `swupdate.cfg` come from the public documentation and from
//! `reports/agent-86.md` in the repository. Another agent wrote that report after
//! reading the source of SWUpdate, and it holds facts only.

use core::fmt;

use crate::setup::{Setup, SwupdateVersion};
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
    /// A string with an integer. An integer without quotes is ignored.
    Digits,
    /// An integer, or a string with one.
    Count,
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
    /// `suricatta`, also with the settings for servers written in Lua.
    Suricatta,
    /// `hawkbit`, read after `suricatta` by the server for hawkBit.
    Hawkbit,
    /// `wfx`, read after `suricatta` by every server written in Lua.
    Wfx,
    /// `gservice`
    General,
    /// `thingsboard`
    Thingsboard,
    Download,
    Delta,
    Webserver,
    /// An entry of `update-types`.
    UpdateType,
    /// A group named after an entry of `processes`.
    Process,
    /// An entry of `custom-http-headers`.
    Header,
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

const fn bits(sections: &[Section]) -> u16 {
    let mut bits = 0;
    let mut index = 0;
    while index < sections.len() {
        bits |= sections[index].bit();
        index += 1;
    }
    bits
}

#[derive(Clone, Copy)]
pub(crate) struct Entry {
    pub setting: Setting,
    name: &'static str,
    pub form: Form,
    /// Where SWUpdate reads it.
    sections: u16,
    /// Where it may stand by mistake. SWUpdate does not read it there.
    ignored: u16,
    /// The first version, if it is known and not older than 2022.12.
    first: Option<SwupdateVersion>,
}

impl Entry {
    /// `true` if SWUpdate reads the name in this section.
    pub(crate) const fn is_read_in(&self, section: Section) -> bool {
        self.sections & section.bit() != 0
    }

    /// `true` if the name may stand in this section by mistake.
    pub(crate) const fn is_ignored_in(&self, section: Section) -> bool {
        self.ignored & section.bit() != 0
    }

    /// The form that this version expects in this section.
    pub(crate) fn form_in(&self, section: Section, setup: Setup) -> Form {
        match (self.setting, section) {
            // One release took a number.
            (Setting::Verbose, _) if setup.is_release(2024, 5) => Form::Number,
            (Setting::Retrywait, Section::Download)
                if setup.is_release(2023, 5) || setup.is_release(2023, 12) =>
            {
                Form::Number
            }
            (Setting::ConnectionTimeout, Section::Thingsboard) => Form::Digits,
            // Only servers written in Lua take a text.
            (Setting::Polldelay, Section::Hawkbit | Section::General | Section::Thingsboard) => {
                Form::Number
            }
            (Setting::Reboot, Section::Globals | Section::UpdateType)
            | (Setting::Id, Section::Hawkbit)
            | (Setting::Value, Section::Header) => Form::Text,
            _ => self.form,
        }
    }

    /// The first version that reads the name in this section, if it is known.
    pub(crate) fn first_in(&self, section: Section) -> Option<SwupdateVersion> {
        match (self.setting, section) {
            (Setting::Reboot, Section::Software) => None,
            (Setting::Targettoken | Setting::Gatewaytoken, Section::Delta) => since(2026, 5),
            (Setting::Retrywait, Section::Download) => since(2023, 5),
            (
                Setting::Nocheckcert
                | Setting::Cafile
                | Setting::Sslkey
                | Setting::Sslcert
                | Setting::Ciphers
                | Setting::Proxy
                | Setting::Interface
                | Setting::MaxDownloadSpeed
                | Setting::Retry,
                Section::Download,
            ) => since(2024, 5),
            _ => self.first,
        }
    }
}

const fn since(year: u16, month: u8) -> Option<SwupdateVersion> {
    Some(SwupdateVersion::new(year, month, 0))
}

macro_rules! settings {
    ($($setting:ident $name:literal $form:ident [$($section:ident)*] $first:expr
        $(, ignored [$($ignored:ident)+])?;)+) => {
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
                sections: bits(&[$(Section::$section),*]),
                ignored: bits(&[$($(Section::$ignored),+)?]),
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
    Loglevel "loglevel" Number [Globals] None,
        ignored [Suricatta Hawkbit Wfx General Thingsboard Download Delta Webserver];
    Syslog "syslog" Flag [Globals] None;
    Bootloader "bootloader" Text [Globals] None;
    PublicKeyFile "public-key-file" Text [Globals] None;
    CaPath "ca-path" Text [Globals] None;
    CertPurpose "cert-purpose" Text [Globals] None;
    ForcedSignerName "forced-signer-name" Text [Globals] None;
    CrlPath "crl-path" Text [Globals] since(2026, 12);
    CrlCheckAll "crl-check-all" Flag [Globals] since(2026, 12);
    DigestProvider "digest-provider" Text [Globals] since(2025, 12);
    HashProvider "hash-provider" Text [Globals] since(2025, 12);
    DecryptProvider "decrypt-provider" Text [Globals] since(2025, 12);
    GpgHomeDir "gpg-home-dir" Text [Globals] since(2023, 12);
    GpgmeProtocol "gpgme-protocol" Text [Globals] since(2023, 12);
    AesKeyFile "aes-key-file" Text [Globals] None;
    DecryptionKeyFile "decryption-key-file" Text [Globals] since(2025, 12);
    DecryptionKey "decryption-key" Text [] None, ignored [Globals];
    Preupdatecmd "preupdatecmd" Text [Globals UpdateType] None;
    Postupdatecmd "postupdatecmd" Text [Globals UpdateType] None;
    NoDowngrading "no-downgrading" Release [Globals UpdateType] None;
    MaxVersion "max-version" Release [Globals UpdateType] None;
    NoReinstalling "no-reinstalling" Release [Globals UpdateType] None;
    UpdateTypeRequired "update-type-required" Flag [Globals] since(2025, 12);
    FwenvConfigLocation "fwenv-config-location" Text [Globals] since(2023, 12);
    NamespaceVars "namespace-vars" Text [Globals] since(2023, 12);
    GenSwversions "gen-swversions" Text [Globals] since(2024, 5);
    MtdBlacklist "mtd-blacklist" Text [Globals] None;
    Select "select" Text [Globals] None;
    SwDescriptionMaxSize "sw-description-max-size" Number [Globals] since(2024, 12);
    CtrlSocketMode "ctrl-socket-mode" Text [Globals] since(2026, 12);
    CtrlSocketGroup "ctrl-socket-group" Text [Globals] since(2026, 12);
    ProgressSocketMode "progress-socket-mode" Text [Globals] since(2026, 12);
    ProgressSocketGroup "progress-socket-group" Text [Globals] since(2026, 12);
    ProgressMaxClients "progress-max-clients" Number [Globals] since(2026, 12);

    // Groups and lists outside of all others
    UpdateTypes "update-types" Block [Top] since(2025, 12);
    Processes "processes" Block [Top] None;
    CustomHttpHeaders "custom-http-headers" Block [Top] None;
    Delta "delta" Block [Top] since(2023, 12);
    Thingsboard "thingsboard" Block [Top] since(2026, 12);
    Wfx "wfx" Block [Top] since(2025, 5);

    // The rights of a process
    Userid "userid" Number [Suricatta Download Webserver Process] None,
        ignored [Globals Delta Hawkbit Wfx General Thingsboard];
    Groupid "groupid" Number [Suricatta Download Webserver Process] None,
        ignored [Globals Delta Hawkbit Wfx General Thingsboard];
    User "user" Text [Suricatta Download Webserver Process] since(2026, 12),
        ignored [Globals Delta Hawkbit Wfx General Thingsboard];
    Group "group" Text [Suricatta Download Webserver Process] since(2026, 12),
        ignored [Globals Delta Hawkbit Wfx General Thingsboard];
    SelinuxContext "selinux-context" Text [Suricatta Download Webserver] since(2026, 12),
        ignored [Globals Delta Hawkbit Wfx General Thingsboard Process];

    // Connections to a server
    Url "url" Text [Suricatta Hawkbit Wfx General Thingsboard Download] None, ignored [Delta];
    Logurl "logurl" Text [General] None;
    Nocheckcert "nocheckcert" Flag [Suricatta Hawkbit General Thingsboard Download Delta]
        since(2024, 12), ignored [Wfx];
    Cafile "cafile" Text [Suricatta Hawkbit Wfx General Thingsboard Download Delta] None;
    Sslkey "sslkey" Text [Suricatta Hawkbit Wfx General Thingsboard Download Delta] None;
    Sslcert "sslcert" Text [Suricatta Hawkbit Wfx General Thingsboard Download Delta] None;
    Sslkeypassword "sslkeypassword" Text
        [Suricatta Hawkbit Wfx General Thingsboard Download Delta] since(2024, 12);
    Ciphers "ciphers" Text [Suricatta Hawkbit Wfx General Thingsboard Download Delta] None;
    TlsGroup "tls_group" Text [Suricatta Hawkbit Wfx General Thingsboard Download Delta]
        since(2026, 12);
    Proxy "proxy" Text [Suricatta Hawkbit Wfx General Thingsboard Download Delta] None;
    Interface "interface" Text [Suricatta Hawkbit General Thingsboard Download Delta] None,
        ignored [Wfx];
    MaxDownloadSpeed "max-download-speed" Text
        [Suricatta Hawkbit General Thingsboard Download Delta] None, ignored [Wfx];
    ApiKeyHeader "api_key_header" Text [Suricatta Hawkbit General Thingsboard Download Delta]
        since(2025, 5), ignored [Wfx];
    ApiKey "api_key" Text [Suricatta Hawkbit General Thingsboard Download Delta]
        since(2025, 5), ignored [Wfx];
    Authentication "authentication" Text [Download] None;
    Retry "retry" Number [Suricatta Hawkbit General Thingsboard Download Delta] None,
        ignored [Wfx];
    Retries "retries" Number [Suricatta Wfx Download] None,
        ignored [Hawkbit General Thingsboard Delta];
    Retrywait "retrywait" Digits [Suricatta Hawkbit General Thingsboard Download Delta] None,
        ignored [Wfx];
    ConnectionTimeout "connection-timeout" Number [Suricatta Hawkbit Thingsboard] None,
        ignored [Wfx];
    Polldelay "polldelay" Count [Suricatta Hawkbit Wfx General Thingsboard] None;
    Logevent "logevent" Block [General] None;

    // suricatta
    Enable "enable" Flag [Suricatta] None, ignored [Hawkbit Wfx];
    Server "server" Text [Suricatta] since(2023, 5), ignored [Hawkbit Wfx];
    Tenant "tenant" Text [Suricatta Hawkbit] None;
    Id "id" Any [Suricatta Hawkbit Wfx] None;
    Targettoken "targettoken" Text [Suricatta Hawkbit Thingsboard Delta] None;
    Gatewaytoken "gatewaytoken" Text [Suricatta Hawkbit Delta] None;
    Usetokentodwl "usetokentodwl" Flag [Suricatta Hawkbit] None;
    InitialReportResendPeriod "initial-report-resend-period" Number [Suricatta Hawkbit] None;

    // Servers written in Lua: options of a connection
    Strictssl "strictssl" Flag [Suricatta Wfx] None,
        ignored [Hawkbit General Thingsboard Download Delta];
    Auth "auth" Text [Suricatta Wfx] None;
    AuthToken "auth_token" Text [Suricatta Wfx] None;
    CachedFile "cached_file" Text [Suricatta Wfx] None;
    DryRun "dry_run" Flag [Suricatta Wfx] None;
    Debug "debug" Flag [Suricatta Wfx] None;
    Usessl "usessl" Flag [Suricatta Wfx] None;
    Nofollow "nofollow" Flag [Suricatta Wfx] None;
    Nocheckanswer "nocheckanswer" Flag [Suricatta Wfx] None;
    Iface "iface" Text [Suricatta Wfx] None;
    LuaConnectionTimeout "connection_timeout" Number [Suricatta Wfx] None;
    LowSpeedTimeout "low_speed_timeout" Number [Suricatta Wfx] None;
    LuaMaxDownloadSpeed "max_download_speed" Any [Suricatta Wfx] None;
    RetrySleep "retry_sleep" Number [Suricatta Wfx] None;

    // Servers written in Lua: wfx, then Mender
    Pstate "pstate" Number [Suricatta Wfx] since(2023, 12);
    Yieldtime "yieldtime" Number [Suricatta Wfx] since(2025, 5);
    Confirm "confirm" Text [Suricatta Wfx] since(2026, 12);
    TenantToken "tenant_token" Text [Suricatta Wfx] since(2026, 12);
    DeviceType "device_type" Text [Suricatta Wfx] since(2026, 12);
    PrivateKey "private_key" Text [Suricatta Wfx] since(2026, 12);
    KeyType "key_type" Text [Suricatta Wfx] since(2026, 12);
    ArtifactName "artifact_name" Text [Suricatta Wfx] since(2026, 12);
    IdentityScript "identity_script" Text [Suricatta Wfx] since(2026, 12);
    InventoryScript "inventory_script" Text [Suricatta Wfx] since(2026, 12);
    InventoryInterval "inventory_interval" Count [Suricatta Wfx] since(2026, 12);
    AbortCheckInterval "abort_check_interval" Count [Suricatta Wfx] since(2026, 12);
    PayloadType "payload_type" Text [Suricatta Wfx] since(2026, 12);

    // thingsboard
    Package "package" Text [Thingsboard] None;
    Title "title" Text [Thingsboard] None;

    // webserver
    DocumentRoot "document_root" Text [Webserver] None;
    DocumentRootOption "document-root" Text [] None, ignored [Webserver];
    ListeningPorts "listening_ports" Any [Webserver] None;
    Port "port" Any [] None, ignored [Webserver];
    SslCertificate "ssl_certificate" Text [Webserver] None;
    SslCertificateKey "ssl_certificate_key" Text [Webserver] None;
    EnableDirectoryListing "enable_directory_listing" Flag [Webserver] None;
    RunPostupdate "run-postupdate" Flag [Webserver] None;
    Timeout "timeout" Number [Webserver Download] None;
    Api "api" Number [] None, ignored [Webserver];
    GlobalAuthFile "global-auth-file" Text [Webserver] None;
    AuthDomain "auth-domain" Text [Webserver] None;
    AllowedOrigin "allowed-origin" Text [Webserver] since(2026, 12);

    // sw-description, shared by all parts
    Version "version" Text [Software Part Thingsboard] None;
    Description "description" Any [Software] None;
    HardwareCompatibility "hardware-compatibility" Block [Software] None;
    UpdateType "update-type" Text [Software] since(2025, 12);
    Reboot "reboot" Any [Software Globals UpdateType] since(2025, 12);
    EmbeddedScript "embedded-script" Text [Software] None;
    NamespaceForVars "namespace-for-vars" Text [Software] since(2023, 12);
    TransactionMarker "bootloader_transaction_marker" Flag [Software] None;
    StateMarker "bootloader_state_marker" Flag [Software] None;
    Output "output" Any [Software] None;

    // sw-description, one part
    Name "name" Text [Part UpdateType Header] None;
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
    Value "value" Any [Part Header] None;
    // Of the parts, only those in `bootenv` have it.
    Namespace "namespace" Text [Part Suricatta Wfx] since(2026, 12);
}

/// Number of settings. `Setting as usize` is below it.
pub(crate) const COUNT: usize = ENTRIES.len();

impl fmt::Display for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The setting with this name in this section, also if SWUpdate does not read it
/// there. See [`Entry::is_read_in`].
pub(crate) fn find(name: Text<'_>, section: Section) -> Option<&'static Entry> {
    ENTRIES.iter().find(|entry| {
        (entry.sections | entry.ignored) & section.bit() != 0 && name.is(entry.name)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::Signatures;
    use crate::text::Style;

    fn entry(name: &str, section: Section) -> Option<&'static Entry> {
        find(Text::new(name.as_bytes(), Style::Bare), section)
    }

    fn setting(name: &str, section: Section) -> Option<Setting> {
        entry(name, section).map(|entry| entry.setting)
    }

    #[test]
    fn places_match_and_names_are_unique() {
        for (index, entry) in ENTRIES.iter().enumerate() {
            assert_eq!(entry.setting as usize, index);
            assert_eq!(entry.setting.name(), entry.name);
            assert!(entry.sections | entry.ignored != 0, "{}", entry.name);
            assert_eq!(entry.sections & entry.ignored, 0, "{}", entry.name);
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
        assert_eq!(setting("url", Section::Download), Some(Setting::Url));
        assert_eq!(setting("url", Section::Webserver), None);
        assert_eq!(setting("", Section::Part), None);
        assert_eq!(setting("version", Section::Software), Some(Setting::Version));
        assert_eq!(setting("version", Section::Part), Some(Setting::Version));
    }

    /// The names of section 4 of `reports/agent-86.md`.
    #[test]
    fn names_that_are_not_read_in_their_place() {
        for (name, section, is_read) in [
            ("api", Section::Webserver, false),
            ("decryption-key", Section::Globals, false),
            ("decryption-key-file", Section::Globals, true),
            ("document-root", Section::Webserver, false),
            ("document_root", Section::Webserver, true),
            ("port", Section::Webserver, false),
            ("listening_ports", Section::Webserver, true),
            ("userid", Section::Globals, false),
            ("groupid", Section::Globals, false),
            ("userid", Section::Delta, false),
            ("groupid", Section::Delta, false),
            ("userid", Section::Download, true),
            ("userid", Section::Process, true),
            ("selinux-context", Section::Globals, false),
            ("selinux-context", Section::Download, true),
            ("loglevel", Section::Globals, true),
            ("loglevel", Section::Download, false),
            ("loglevel", Section::Suricatta, false),
            ("loglevel", Section::Webserver, false),
            ("retries", Section::Delta, false),
            ("retries", Section::General, false),
            ("retries", Section::Thingsboard, false),
            ("retries", Section::Download, true),
            ("url", Section::Delta, false),
            ("nocheckcert", Section::Wfx, false),
            ("strictssl", Section::Wfx, true),
        ] {
            let entry = entry(name, section).unwrap();
            assert_eq!(entry.is_read_in(section), is_read, "{name} {section:?}");
        }
    }

    #[test]
    fn forms_and_first_versions_depend_on_the_place() {
        let newest = Setup::new(Signatures::Cms);
        let with = |year, month| newest.with_version(SwupdateVersion::new(year, month, 1));
        let form = |name, section, setup| entry(name, section).unwrap().form_in(section, setup);
        assert_eq!(form("verbose", Section::Globals, newest), Form::Flag);
        assert_eq!(form("verbose", Section::Globals, with(2024, 5)), Form::Number);
        assert_eq!(form("retrywait", Section::Download, newest), Form::Digits);
        assert_eq!(form("retrywait", Section::Download, with(2023, 5)), Form::Number);
        assert_eq!(form("retrywait", Section::Download, with(2023, 12)), Form::Number);
        assert_eq!(form("retrywait", Section::Download, with(2024, 5)), Form::Digits);
        assert_eq!(form("retrywait", Section::Suricatta, with(2023, 5)), Form::Digits);
        let timeout = "connection-timeout";
        assert_eq!(form(timeout, Section::Suricatta, newest), Form::Number);
        assert_eq!(form(timeout, Section::Thingsboard, newest), Form::Digits);
        assert_eq!(form("reboot", Section::UpdateType, newest), Form::Text);
        assert_eq!(form("reboot", Section::Software, newest), Form::Any);

        let first = |name, section| entry(name, section).unwrap().first_in(section);
        assert_eq!(first("reboot", Section::Software), None);
        assert_eq!(first("reboot", Section::Globals), since(2025, 12));
        assert_eq!(first("targettoken", Section::Suricatta), None);
        assert_eq!(first("targettoken", Section::Delta), since(2026, 5));
        assert_eq!(first("nocheckcert", Section::Suricatta), since(2024, 12));
        assert_eq!(first("nocheckcert", Section::Download), since(2024, 5));
        assert_eq!(first("cafile", Section::General), None);
        assert_eq!(first("user", Section::Webserver), since(2026, 12));
    }
}
