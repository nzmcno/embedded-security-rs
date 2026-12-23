//! The settings of both files: form of the value and versions that know them.

use crate::context::{before, between, since, Dialect, Program, Span, ALL, NONE};
use crate::json::{Number, Scalar};
use crate::text::Text;
use core::fmt;

/// What the value of a setting has to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    Text,
    Flag,
    /// 32 bits with a sign. The programs use `int`, which has 32 bits on some
    /// devices.
    Int,
    U16,
    U32,
    /// Values above the largest `i64` are not accepted here.
    U64,
    /// A list of strings.
    Texts,
    /// A section with settings of its own.
    Object,
    /// A list of sections.
    Objects,
}

/// The value of a setting that is no section and no list.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Plain<'a> {
    Flag(bool),
    Number(i64),
    Text(Text<'a>),
}

impl Form {
    pub(crate) const fn is_list(self) -> bool {
        matches!(self, Self::Texts | Self::Objects)
    }

    /// The value, and whether the program accepts its type. A number with a
    /// fraction has both: a value, and a type that only some versions accept.
    pub(crate) fn read(self, scalar: Scalar<'_>, dialect: Dialect) -> (Option<Plain<'_>>, bool) {
        let value = match (self, scalar) {
            (Self::Text, Scalar::Text(text)) => Some(Plain::Text(text)),
            (Self::Flag, Scalar::Flag(flag)) => Some(Plain::Flag(flag)),
            (_, Scalar::Number(Number { value, is_whole })) => {
                let value = value.filter(|value| self.has_number(*value));
                let is_accepted = value.is_some() && (is_whole || dialect == Dialect::Cpp);
                return (value.map(Plain::Number), is_accepted);
            }
            _ => None,
        };
        (value, value.is_some())
    }

    fn has_number(self, value: i64) -> bool {
        match self {
            Self::Int => i32::try_from(value).is_ok(),
            Self::U16 => u16::try_from(value).is_ok(),
            Self::U32 => u32::try_from(value).is_ok(),
            Self::U64 => value >= 0,
            Self::Text | Self::Flag | Self::Texts | Self::Object | Self::Objects => false,
        }
    }
}

struct Row {
    key: Key,
    /// The names of the sections and of the setting, with dots between them.
    path: &'static str,
    form: Form,
    client: Span,
    connect: Span,
}

macro_rules! keys {
    ($($key:ident $path:literal $form:ident $client:expr, $connect:expr;)*) => {
        /// A setting of `mender.conf`, of `mender-connect.conf`, or of both.
        ///
        /// Displayed with the names of its sections, for example
        /// `HttpsClient.Key`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Key {
            $(#[doc = concat!("`", $path, "`")] $key,)*
        }

        /// Number of settings.
        pub(crate) const COUNT: usize = [$($path),*].len();

        /// In the order of the enum.
        static ROWS: [Row; COUNT] = [$(Row {
            key: Key::$key,
            path: $path,
            form: Form::$form,
            client: $client,
            connect: $connect,
        },)*];
    };
}

keys! {
    ArtifactVerifyKey "ArtifactVerifyKey" Text ALL, NONE;
    ArtifactVerifyKeys "ArtifactVerifyKeys" Texts since(3, 5, 0), NONE;
    BootUtilitiesGetNextActivePart "BootUtilitiesGetNextActivePart" Text between((3, 1), (4, 0)), NONE;
    BootUtilitiesSetActivePart "BootUtilitiesSetActivePart" Text between((3, 1), (4, 0)), NONE;
    Connectivity "Connectivity" Object between((3, 3), (4, 0)), NONE;
    ConnectivityDisableKeepAlive "Connectivity.DisableKeepAlive" Flag between((3, 3), (4, 0)), NONE;
    ConnectivityIdleConnTimeout "Connectivity.IdleConnTimeoutSeconds" Int between((3, 3), (4, 0)), NONE;
    DaemonLogLevel "DaemonLogLevel" Text since(3, 4, 0), NONE;
    DBus "DBus" Object before(4, 0, 0), NONE;
    DBusEnabled "DBus.Enabled" Flag before(4, 0, 0), NONE;
    DeviceTier "DeviceTier" Text since(5, 1, 0), NONE;
    DeviceTypeFile "DeviceTypeFile" Text ALL, NONE;
    HttpsClient "HttpsClient" Object ALL, before(2, 0, 0);
    HttpsClientCertificate "HttpsClient.Certificate" Text ALL, before(2, 0, 0);
    HttpsClientKey "HttpsClient.Key" Text ALL, before(2, 0, 0);
    HttpsClientSslEngine "HttpsClient.SSLEngine" Text ALL, before(2, 0, 0);
    InventoryPollInterval "InventoryPollIntervalSeconds" Int ALL, NONE;
    ModuleTimeout "ModuleTimeoutSeconds" Int ALL, NONE;
    RetryDownloadCount "RetryDownloadCount" Int since(5, 1, 0), NONE;
    RetryPollCount "RetryPollCount" Int since(3, 3, 0), NONE;
    RetryPollInterval "RetryPollIntervalSeconds" Int ALL, NONE;
    RootfsPartA "RootfsPartA" Text ALL, NONE;
    RootfsPartB "RootfsPartB" Text ALL, NONE;
    Security "Security" Object ALL, NONE;
    SecurityAuthPrivateKey "Security.AuthPrivateKey" Text ALL, NONE;
    SecuritySslEngine "Security.SSLEngine" Text ALL, NONE;
    ServerCertificate "ServerCertificate" Text ALL, before(2, 0, 0);
    Servers "Servers" Objects ALL, before(2, 0, 0);
    ServersServerUrl "Servers.ServerURL" Text ALL, before(2, 0, 0);
    ServersTenantToken "Servers.TenantToken" Text since(5, 2, 0), NONE;
    ServerUrl "ServerURL" Text ALL, before(2, 0, 0);
    SkipVerify "SkipVerify" Flag ALL, before(2, 0, 0);
    StateScriptRetryInterval "StateScriptRetryIntervalSeconds" Int ALL, NONE;
    StateScriptRetryTimeout "StateScriptRetryTimeoutSeconds" Int ALL, NONE;
    StateScriptTimeout "StateScriptTimeoutSeconds" Int ALL, NONE;
    TenantToken "TenantToken" Text ALL, NONE;
    UpdateControlMapBootExpirationTime "UpdateControlMapBootExpirationTimeSeconds" Int between((3, 0), (4, 0)), NONE;
    UpdateControlMapExpirationTime "UpdateControlMapExpirationTimeSeconds" Int between((3, 0), (4, 0)), NONE;
    UpdateLogPath "UpdateLogPath" Text ALL, NONE;
    UpdatePollInterval "UpdatePollIntervalSeconds" Int ALL, NONE;

    ClientProtocol "ClientProtocol" Text NONE, before(2, 0, 0);
    FileTransfer "FileTransfer" Object NONE, since(1, 1, 0);
    FileTransferDisable "FileTransfer.Disable" Flag NONE, since(1, 1, 0);
    Limits "Limits" Object NONE, since(1, 2, 0);
    LimitsEnabled "Limits.Enabled" Flag NONE, since(1, 2, 0);
    LimitsFileTransfer "Limits.FileTransfer" Object NONE, since(1, 2, 0);
    LimitsAllowOverwrite "Limits.FileTransfer.AllowOverwrite" Flag NONE, since(1, 2, 0);
    LimitsAllowSuid "Limits.FileTransfer.AllowSuid" Flag NONE, since(1, 2, 0);
    LimitsChroot "Limits.FileTransfer.Chroot" Text NONE, since(1, 2, 0);
    LimitsCounters "Limits.FileTransfer.Counters" Object NONE, since(1, 2, 0);
    LimitsMaxBytesRx "Limits.FileTransfer.Counters.MaxBytesRxPerMinute" U64 NONE, since(1, 2, 0);
    LimitsMaxBytesTx "Limits.FileTransfer.Counters.MaxBytesTxPerMinute" U64 NONE, since(1, 2, 0);
    LimitsFollowSymLinks "Limits.FileTransfer.FollowSymLinks" Flag NONE, since(1, 2, 0);
    LimitsGroupGet "Limits.FileTransfer.GroupGet" Texts NONE, since(1, 2, 0);
    LimitsGroupPut "Limits.FileTransfer.GroupPut" Text NONE, since(1, 2, 0);
    LimitsMaxFileSize "Limits.FileTransfer.MaxFileSize" U64 NONE, since(1, 2, 0);
    LimitsOwnerGet "Limits.FileTransfer.OwnerGet" Texts NONE, since(1, 2, 0);
    LimitsOwnerPut "Limits.FileTransfer.OwnerPut" Text NONE, since(1, 2, 0);
    LimitsPreserveMode "Limits.FileTransfer.PreserveMode" Flag NONE, since(1, 2, 0);
    LimitsPreserveOwner "Limits.FileTransfer.PreserveOwner" Flag NONE, since(1, 2, 0);
    LimitsRegularFilesOnly "Limits.FileTransfer.RegularFilesOnly" Flag NONE, since(1, 2, 0);
    LimitsUmask "Limits.FileTransfer.Umask" Text NONE, since(1, 2, 0);
    MenderClient "MenderClient" Object NONE, since(1, 1, 0);
    MenderClientDisable "MenderClient.Disable" Flag NONE, since(1, 1, 0);
    PortForward "PortForward" Object NONE, since(1, 1, 0);
    PortForwardDisable "PortForward.Disable" Flag NONE, since(1, 1, 0);
    ReconnectInterval "ReconnectIntervalSeconds" Int NONE, ALL;
    Sessions "Sessions" Object NONE, ALL;
    SessionsExpireAfter "Sessions.ExpireAfter" U32 NONE, ALL;
    SessionsExpireAfterIdle "Sessions.ExpireAfterIdle" U32 NONE, ALL;
    SessionsMaxPerUser "Sessions.MaxPerUser" U32 NONE, ALL;
    SessionsStopExpired "Sessions.StopExpired" Flag NONE, ALL;
    ShellArguments "ShellArguments" Texts NONE, ALL;
    ShellCommand "ShellCommand" Text NONE, ALL;
    Terminal "Terminal" Object NONE, ALL;
    TerminalDisable "Terminal.Disable" Flag NONE, since(1, 1, 0);
    TerminalHeight "Terminal.Height" U16 NONE, ALL;
    TerminalWidth "Terminal.Width" U16 NONE, ALL;
    User "User" Text NONE, ALL;
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.row().path)
    }
}

impl Key {
    /// The table is made from the same list as the enum, so the index fits.
    fn row(self) -> &'static Row {
        &ROWS[self as usize]
    }

    pub(crate) fn form(self) -> Form {
        self.row().form
    }

    pub(crate) fn span(self, program: Program) -> Span {
        self.row().span(program)
    }

    /// The section that the setting is in.
    pub(crate) fn section(self) -> Option<Self> {
        let (section, _) = self.row().path.rsplit_once('.')?;
        ROWS.iter().find(|row| row.path == section).map(|row| row.key)
    }

    pub(crate) fn all() -> impl Iterator<Item = Self> {
        ROWS.iter().map(|row| row.key)
    }

    /// The settings of a section.
    pub(crate) fn settings(self) -> impl Iterator<Item = Self> {
        let section = Some(self.row().path);
        ROWS.iter()
            .filter(move |row| row.section_and_name().0 == section)
            .map(|row| row.key)
    }

    /// `true` if the device is less protected when a program ignores the setting.
    pub(crate) const fn is_protection(self) -> bool {
        matches!(
            self,
            Self::ArtifactVerifyKeys
                | Self::FileTransfer
                | Self::Limits
                | Self::PortForward
                | Self::TerminalDisable
        )
    }
}

impl Row {
    fn span(&self, program: Program) -> Span {
        match program {
            Program::Client => self.client,
            Program::Connect => self.connect,
        }
    }

    /// The path of the section, and the last name.
    fn section_and_name(&self) -> (Option<&'static str>, &'static str) {
        match self.path.rsplit_once('.') {
            Some((section, name)) => (Some(section), name),
            None => (None, self.path),
        }
    }
}

/// How a name in the text compares with the name of a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Likeness {
    Same,
    /// Same only for programs that take `U+017F` for `s` and `U+212A` for `k`.
    Lookalike,
    Different,
}

fn compare(name: Text<'_>, expected: &str) -> Likeness {
    let mut chars = name.chars();
    let mut likeness = Likeness::Same;
    for expected in expected.chars() {
        let char = match chars.next() {
            Some('\u{17F}') => 's',
            Some('\u{212A}') => 'k',
            Some(char) if char.eq_ignore_ascii_case(&expected) => continue,
            _ => return Likeness::Different,
        };
        if !char.eq_ignore_ascii_case(&expected) {
            return Likeness::Different;
        }
        likeness = Likeness::Lookalike;
    }
    if chars.next().is_some() {
        Likeness::Different
    } else {
        likeness
    }
}

/// The setting with this name in this section. `true` if the name only looks like
/// it.
pub(crate) fn find(program: Program, section: Option<Key>, name: Text<'_>) -> Option<(Key, bool)> {
    let section = section.map(|section| section.row().path);
    ROWS.iter()
        .filter(|row| row.span(program).is_some())
        .find_map(|row| {
            let (row_section, row_name) = row.section_and_name();
            if row_section != section {
                return None;
            }
            match compare(name, row_name) {
                Likeness::Same => Some((row.key, false)),
                Likeness::Lookalike => Some((row.key, true)),
                Likeness::Different => None,
            }
        })
}

/// `true` if a setting of either program has this name, in any section.
pub(crate) fn is_name_of_any(name: Text<'_>) -> bool {
    ROWS.iter()
        .any(|row| compare(name, row.section_and_name().1) != Likeness::Different)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn the_table_fits_the_enum() {
        for (index, row) in ROWS.iter().enumerate() {
            assert_eq!(row.key as usize, index);
            assert_eq!(row.key.to_string(), row.path);
            assert!(row.client.is_some() || row.connect.is_some(), "{}", row.path);
            // Each section stands in the table.
            assert_eq!(row.key.section().is_some(), row.path.contains('.'));
            let same = ROWS.iter().filter(|other| other.path == row.path);
            assert_eq!(same.count(), 1, "{}", row.path);
        }
    }

    #[test]
    fn names() {
        let client = |section, name| find(Program::Client, section, Text::new(name));
        assert_eq!(client(None, "SkipVerify"), Some((Key::SkipVerify, false)));
        assert_eq!(client(None, r"\u0053kipverify"), Some((Key::SkipVerify, false)));
        assert_eq!(client(None, "\u{17F}\u{212A}ipVerify"), Some((Key::SkipVerify, true)));
        assert_eq!(client(None, "\u{17F}erverURL"), Some((Key::ServerUrl, true)));
        assert_eq!(client(None, "\u{17F}erverURLs"), None);
        assert_eq!(client(None, "SkipVerif"), None);
        assert_eq!(client(None, "HttpsClient.Key"), None);
        assert_eq!(client(None, "Key"), None);
        let section = Some(Key::HttpsClient);
        assert_eq!(client(section, "key"), Some((Key::HttpsClientKey, false)));
        assert_eq!(client(section, "SkipVerify"), None);
        assert_eq!(client(None, "User"), None);
        let connect = find(Program::Connect, None, Text::new("USER"));
        assert_eq!(connect, Some((Key::User, false)));
    }

    #[test]
    fn names_in_other_places() {
        assert!(is_name_of_any(Text::new("chroot")));
        assert!(is_name_of_any(Text::new("SkipVerify")));
        assert!(!is_name_of_any(Text::new("PreserveGroup")));
    }

    #[test]
    fn values() {
        let number = |form: Form, value, is_whole, dialect| {
            let scalar = Scalar::Number(Number {
                value: Some(value),
                is_whole,
            });
            let (value, is_accepted) = form.read(scalar, dialect);
            (value.is_some(), is_accepted)
        };
        assert_eq!(number(Form::Int, 1800, true, Dialect::Go), (true, true));
        assert_eq!(number(Form::Int, 1800, false, Dialect::Go), (true, false));
        assert_eq!(number(Form::Int, 1800, false, Dialect::Unknown), (true, false));
        assert_eq!(number(Form::Int, 1800, false, Dialect::Cpp), (true, true));
        assert_eq!(number(Form::Int, 1 << 31, true, Dialect::Cpp), (false, false));
        assert_eq!(number(Form::U32, 1 << 31, true, Dialect::Go), (true, true));
        assert_eq!(number(Form::U16, 1 << 16, true, Dialect::Go), (false, false));
        assert_eq!(number(Form::U64, -1, true, Dialect::Go), (false, false));
        assert_eq!(number(Form::Flag, 1, true, Dialect::Cpp), (false, false));

        let (value, is_accepted) = Form::Flag.read(Scalar::Text(Text::new("true")), Dialect::Cpp);
        assert!(value.is_none() && !is_accepted);
        let (value, is_accepted) = Form::Flag.read(Scalar::Flag(true), Dialect::Go);
        assert!(matches!(value, Some(Plain::Flag(true))) && is_accepted);
    }
}
