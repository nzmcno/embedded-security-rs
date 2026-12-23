//! Results of an audit.

use core::fmt;

use crate::setting::Setting;

/// Receives the findings of an audit.
pub(crate) type Report<'r> = dyn FnMut(Finding) + 'r;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing, or a limit of this audit.
    Info,
    /// Unusual or a little weaker than necessary; check that it is intended.
    Low,
    /// Clearly weaker than necessary, not effective as written, or unknown.
    Medium,
    /// Anybody may be able to install software, SWUpdate refuses the file or the
    /// image, or a part of the input was not evaluated.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// What was found. No variant carries text from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// Binary or encrypted data, UTF-16 or XML. Nothing was evaluated.
    FormatUnknown,
    /// The text starts with a UTF-8 byte order mark.
    ByteOrderMark,
    /// The line has a control character, a Unicode line separator or a text
    /// direction character, and may look different from what is read.
    MisleadingCharacter,
    /// The first place that neither libconfig nor JSON allows.
    SyntaxError,
    /// A PKCS#11 URI with a PIN stands in the text, perhaps in a comment.
    PinInText,
    /// A URL with a user name and a password stands in the text, perhaps in a
    /// comment.
    PasswordInUrl,
    /// The group already has a setting with this name.
    NameRepeated,
    /// The name is not in the documentation that this crate follows, or belongs
    /// to another place. Not evaluated.
    NameUnknown,
    /// The manual of libconfig allows no dot in a name.
    NameWithDot,
    /// Not a section or list that this crate knows. Not evaluated, or only in part.
    SectionUnknown,
    /// A backslash is followed by a character that has no meaning there.
    EscapeUnknown,
    /// An `@include`. The other file was not read.
    IncludeNotFollowed,
    /// Attributes come from another place (`ref`). They were not looked up.
    LinkNotFollowed,
    /// The build system has not replaced a variable yet.
    Placeholder,
    /// More levels inside of each other than this crate follows.
    TooDeep,
    /// More names at one time than this crate compares.
    TooManyNames,
    /// The value has the wrong type or form.
    ValueInvalid(Setting),
    /// The value is not one that this crate knows.
    ValueUnknown(Setting),
    /// The value is empty.
    SettingEmpty(Setting),
    /// The stated version does not know the setting.
    SettingTooNew(Setting),
    /// SWUpdate does not read the name in this place.
    SettingWithoutEffect(Setting),
    /// Another setting of the group wins over this one.
    SettingOverridden(Setting),
    /// `hawkbit` or `wfx` repeats settings of `suricatta`.
    GroupsOverlap,
    /// The text is longer than what SWUpdate keeps of it.
    ValueTooLong(Setting),
    /// Release notes were not compared for the stated version.
    VersionUnchecked,
    /// No group `globals`.
    GlobalsMissing,

    /// The caller did not say whether images have to be signed.
    SignaturesNotStated,
    /// Images do not have to be signed.
    SignaturesNotRequired,
    /// The setting is necessary for the check of signatures.
    SettingMissing(Setting),
    /// A key is named, but images do not have to be signed.
    KeyUnused(Setting),
    /// The setting is about certificates, but the kind of signature that is stated,
    /// or that belongs to `digest-provider`, has none or does not look at it.
    SettingUnused(Setting),
    /// GHSA-p837-xh6v-hmff.
    AnyCertificateAccepted,
    /// GHSA-9r86-v62q-p96r and GHSA-68fx-rv4m-vh4r.
    SignerNameBypass,
    /// Every certificate for e-mail of the authority can sign.
    SignersNotLimited,
    /// A stolen signing key cannot be blocked.
    NoRevocationCheck,
    /// Only the certificate of the signer is looked up in a revocation list.
    RevocationPartial,
    /// Without current lists, no update works.
    RevocationListNeeded,
    /// No lowest version.
    OlderImages,
    /// An image may leave out its type.
    UpdateTypeOptional,
    /// A key for encrypted images.
    DecryptionKey(Setting),
    /// Every local user can hand over images and commands.
    ControlSocketOpen,
    /// Every local user can follow updates and use up connections.
    ProgressSocketOpen,
    /// Processes with a user of their own may not get to the socket.
    SocketNotReachable(Setting),
    /// Updates fail when all places at the progress socket are taken.
    ProgressClientsLimited,
    /// The choice of the parts does not change with the copy that is running.
    SelectionFixed,
    /// The new software may not start by itself.
    RestartOff(Setting),

    /// The connection is not encrypted.
    PlainHttp(Setting),
    /// Certificates of the server are not checked. The setting is `nocheckcert`, or
    /// `strictssl` for servers written in Lua.
    CertificateNotChecked(Setting),
    /// The result of the last update is not looked at.
    ResultFixed(Setting),
    /// Images are not installed.
    DryRun,
    /// The web server lets everybody upload.
    WebNoAuthentication,
    /// One of the two settings for passwords is missing.
    WebAuthenticationIncomplete,
    /// One of the two web servers knows neither passwords nor origins.
    WebServerUnknown,
    /// The caller did not state that the web server is started with TLS.
    WebNoTls,
    /// TLS was stated, but the text does not name certificate and key.
    WebTlsIncomplete,
    /// Other web pages may upload from the browser of a user.
    WebAnyOrigin,
    /// A client that stops sending blocks other updates.
    WebNoTimeout,
    /// No directory with the pages.
    WebNoRoot,
    /// The web server shows the content of directories.
    WebListing,
    /// A process with network access has all rights.
    RunsAsRoot,
    /// A process has a user of its own, but still the group of SWUpdate.
    RootGroup,
    /// A user or group that is given by its name.
    UserByName(Setting),
    /// The token is valid for all devices of a tenant.
    SharedToken,
    /// A secret of the device stands in the text.
    SecretInText(Setting),
    /// Headers for each request, whose values can be secrets.
    HttpHeaders,
    /// The token goes to every server that has images.
    TokenWithDownload,
    /// Only one of `sslcert` and `sslkey`.
    ClientCertificateIncomplete,
    /// The cipher list names weak ciphers.
    CiphersWeak,
    /// The cipher list replaces the default of the TLS library.
    CiphersSet,
    /// A program that runs with an update.
    Command(Setting),
    /// Programs that SWUpdate starts.
    Processes,
    /// Such a program keeps the rights of SWUpdate.
    ProcessesAsRoot,
    /// Every user of the device may be able to replace the file.
    PathTemporary(Setting),
    /// Outside of the directories of the installed system.
    PathUnusual(Setting),
    /// The path contains `..`.
    PathUnclear(Setting),
    /// A detailed log can contain addresses and tokens.
    TraceLog(Setting),
    /// SWUpdate does not tell the boot loader about updates.
    BootloaderNone,

    /// No group `software`.
    SoftwareMissing,
    /// Nothing to install.
    NoParts,
    /// A file of the image has no `sha256`.
    HashMissing,
    /// `sha256` is not 64 hexadecimal digits.
    HashInvalid,
    /// An entry names no file, and its handler needs one.
    FileMissing,
    /// The default handler is used.
    TypeMissing,
    /// A handler that this crate does not know.
    HandlerUnknown,
    /// Lua code in the description. It can change everything that was judged.
    EmbeddedScript,
    /// Functions of the embedded script that run for a part.
    Hooks,
    /// Lua scripts from the image.
    Scripts,
    /// Shell scripts from the image.
    ShellScripts,
    /// A program from the image is started.
    Executor,
    /// A part is handed to another program.
    Remote,
    /// A part is sent to another device.
    Forwarded,
    /// Parts of the content are downloaded during the installation.
    Delta,
    /// The content comes from the device, not from the image.
    Copied,
    /// The layout of the storage is changed.
    Partitions,
    /// The part is written before its hash is known to be right.
    Streamed,
    /// `aes-key` stands in the text.
    KeyInText,
    /// An encrypted part without its own `ivt`.
    IvMissing,
    /// No version for the image.
    VersionMissing,
    /// `install-if-higher` or similar without what it compares.
    VersionCheckIncomplete,
    /// The image does not say for which hardware it is.
    HardwareNotLimited,
    /// A pattern accepts more than it seems to.
    HardwarePattern,
    /// There is no other place for the software that is running.
    OneCopy,
    /// Two modes write to the same place.
    SameTarget,
    /// A mode does not tell the boot loader what to start.
    NoSwitch,
    /// A boot loader variable marks the new software as working before it ran.
    MarkedGood,
    /// SWUpdate does not mark the update in the boot loader.
    MarkerOff(Setting),
}

impl FindingKind {
    const fn parts(&self) -> (&'static str, Option<Setting>, &'static str) {
        match self {
            Self::FormatUnknown => (
                "SWU-FORMAT",
                None,
                "neither libconfig nor JSON (binary, encrypted, UTF-16 or XML), not evaluated",
            ),
            Self::ByteOrderMark => (
                "SWU-BYTE-ORDER-MARK",
                None,
                "the text starts with a byte order mark, which libconfig does not define",
            ),
            Self::MisleadingCharacter => (
                "SWU-MISLEADING-CHAR",
                None,
                "the line may look different from what is read",
            ),
            Self::SyntaxError => (
                "SWU-SYNTAX",
                None,
                "first syntax error, SWUpdate refuses the text",
            ),
            Self::PinInText => ("SWU-PIN-IN-TEXT", None, "a PIN stands in the text"),
            Self::PasswordInUrl => (
                "SWU-PASSWORD-IN-URL",
                None,
                "a URL contains a password",
            ),
            Self::NameRepeated => (
                "SWU-NAME-REPEATED",
                None,
                "the group already has this name, libconfig refuses the text",
            ),
            Self::NameUnknown => (
                "SWU-NAME-UNKNOWN",
                None,
                "the name is not known here, not evaluated; check the spelling",
            ),
            Self::NameWithDot => (
                "SWU-NAME-WITH-DOT",
                None,
                "libconfig documents no dot in names",
            ),
            Self::SectionUnknown => (
                "SWU-SECTION-UNKNOWN",
                None,
                "the section is not known here or has another form, not fully evaluated",
            ),
            Self::EscapeUnknown => (
                "SWU-ESCAPE-UNKNOWN",
                None,
                "a backslash sequence has no defined meaning",
            ),
            Self::IncludeNotFollowed => (
                "SWU-INCLUDE",
                None,
                "the other file is not read, findings about missing settings may be wrong",
            ),
            Self::LinkNotFollowed => (
                "SWU-LINK",
                None,
                "attributes come from another place, not evaluated",
            ),
            Self::Placeholder => (
                "SWU-PLACEHOLDER",
                None,
                "a variable of the build system, audit the text after the build",
            ),
            Self::TooDeep => (
                "SWU-TOO-DEEP",
                None,
                "too many levels, the parts below are not evaluated",
            ),
            Self::TooManyNames => (
                "SWU-TOO-MANY-NAMES",
                None,
                "too many names, repeated ones may go unnoticed",
            ),
            Self::ValueInvalid(setting) => (
                "SWU-VALUE-INVALID",
                Some(*setting),
                "the value has the wrong type or form",
            ),
            Self::ValueUnknown(setting) => (
                "SWU-VALUE-UNKNOWN",
                Some(*setting),
                "the value is not known here, not evaluated",
            ),
            Self::SettingEmpty(setting) => (
                "SWU-SETTING-EMPTY",
                Some(*setting),
                "empty, judged like a missing setting",
            ),
            Self::SettingTooNew(setting) => (
                "SWU-SETTING-TOO-NEW",
                Some(*setting),
                "the stated version does not know it, judged like a missing setting",
            ),
            Self::SettingWithoutEffect(setting) => (
                "SWU-SETTING-NO-EFFECT",
                Some(*setting),
                without_effect(*setting),
            ),
            Self::SettingOverridden(setting) => (
                "SWU-SETTING-OVERRIDDEN",
                Some(*setting),
                "another setting of this group wins, this value is not used",
            ),
            Self::GroupsOverlap => (
                "SWU-GROUPS-OVERLAP",
                None,
                "names that suricatta has as well; it is read first, and the values here win",
            ),
            Self::ValueTooLong(setting) => (
                "SWU-VALUE-TOO-LONG",
                Some(*setting),
                "SWUpdate may keep only the start of this text",
            ),
            Self::VersionUnchecked => (
                "SWU-VERSION-UNCHECKED",
                None,
                "the stated version was not compared, findings may be wrong",
            ),
            Self::GlobalsMissing => (
                "SWU-GLOBALS-MISSING",
                None,
                "no group globals, SWUpdate stops with an error",
            ),
            Self::SignaturesNotStated => (
                "SWU-SIGNATURES-NOT-STATED",
                None,
                "not known whether images have to be signed, judged as if not",
            ),
            Self::SignaturesNotRequired => (
                "SWU-SIGNATURES-NOT-REQUIRED",
                None,
                "whoever can deliver an image can install any software",
            ),
            Self::SettingMissing(setting) => (
                "SWU-SETTING-MISSING",
                Some(*setting),
                "missing, signatures cannot be checked unless an option provides it",
            ),
            Self::KeyUnused(setting) => (
                "SWU-KEY-UNUSED",
                Some(*setting),
                "a key is set, but signatures are not required",
            ),
            Self::SettingUnused(setting) => (
                "SWU-SETTING-UNUSED",
                Some(*setting),
                "only for signatures made with certificates (CMS), has no effect here",
            ),
            Self::AnyCertificateAccepted => (
                "SWU-ANY-CERTIFICATE",
                Some(Setting::GpgmeProtocol),
                "with cms, versions before 2026.05.2 accept any certificate",
            ),
            Self::SignerNameBypass => (
                "SWU-SIGNER-NAME-BYPASS",
                Some(Setting::ForcedSignerName),
                "before 2026.05.2, the name can be bypassed and an unsigned image can crash SWUpdate",
            ),
            Self::SignersNotLimited => (
                "SWU-SIGNERS-NOT-LIMITED",
                None,
                "every e-mail certificate of the authority can sign",
            ),
            Self::NoRevocationCheck => (
                "SWU-NO-REVOCATION-CHECK",
                None,
                "no crl-path, or a version before 2026.12; a stolen signing key stays valid",
            ),
            Self::RevocationPartial => (
                "SWU-REVOCATION-PARTIAL",
                None,
                "no crl-check-all, revoked intermediate certificates go unnoticed",
            ),
            Self::RevocationListNeeded => (
                "SWU-REVOCATION-LIST-NEEDED",
                None,
                "updates stop working when a revocation list is missing or expired",
            ),
            Self::OlderImages => (
                "SWU-OLDER-IMAGES",
                None,
                "no lowest version, old images with known weaknesses can be installed",
            ),
            Self::UpdateTypeOptional => (
                "SWU-UPDATE-TYPE-OPTIONAL",
                None,
                "an image without a type gets the rules of globals",
            ),
            Self::DecryptionKey(setting) => (
                "SWU-DECRYPTION-KEY",
                Some(*setting),
                "who can read this key can read encrypted images; it does not prove their origin",
            ),
            Self::ControlSocketOpen => (
                "SWU-CONTROL-SOCKET-OPEN",
                Some(Setting::CtrlSocketMode),
                "every local user can hand over images and commands; before 2026.12 always",
            ),
            Self::ProgressSocketOpen => (
                "SWU-PROGRESS-SOCKET-OPEN",
                Some(Setting::ProgressSocketMode),
                "every local user can follow updates and use up connections; before 2026.12 always",
            ),
            Self::SocketNotReachable(setting) => (
                "SWU-SOCKET-GROUP",
                Some(*setting),
                "processes with their own user may not get in, updates can stop; use one group",
            ),
            Self::ProgressClientsLimited => (
                "SWU-PROGRESS-LIMIT",
                Some(Setting::ProgressMaxClients),
                "updates fail when all places are taken, SWUpdate itself needs some",
            ),
            Self::SelectionFixed => (
                "SWU-SELECTION-FIXED",
                Some(Setting::Select),
                "always the same parts, running software may be written over",
            ),
            Self::RestartOff(setting) => (
                "SWU-RESTART-OFF",
                Some(*setting),
                "the old software may go on running after an update",
            ),
            Self::PlainHttp(setting) => (
                "SWU-PLAIN-HTTP",
                Some(*setting),
                "not https, others in the network can read and change the traffic",
            ),
            Self::CertificateNotChecked(setting) => (
                "SWU-CERT-NOT-CHECKED",
                Some(*setting),
                "any server is accepted, others in the network can read and change the traffic",
            ),
            Self::ResultFixed(setting) => (
                "SWU-RESULT-FIXED",
                Some(*setting),
                "every update gets this result, whether the new software works or not",
            ),
            Self::DryRun => (
                "SWU-DRY-RUN",
                Some(Setting::DryRun),
                "images are not really installed, the device gets no updates",
            ),
            Self::WebNoAuthentication => (
                "SWU-WEB-NO-AUTH",
                None,
                "the web server asks for no password",
            ),
            Self::WebAuthenticationIncomplete => (
                "SWU-WEB-AUTH-INCOMPLETE",
                None,
                "one of two settings is missing; before 2026.12 all get in, since then nobody",
            ),
            Self::WebServerUnknown => (
                "SWU-WEB-SERVER-KIND",
                None,
                "a build with libwebsockets ignores passwords and origins, check which one it is",
            ),
            Self::WebNoTls => (
                "SWU-WEB-NO-TLS",
                None,
                "only an option turns TLS on, not this file; else others can read passwords",
            ),
            Self::WebTlsIncomplete => (
                "SWU-WEB-TLS-FILES",
                None,
                "TLS needs ssl_certificate and ssl_certificate_key, or options for both",
            ),
            Self::WebAnyOrigin => (
                "SWU-WEB-ANY-ORIGIN",
                Some(Setting::AllowedOrigin),
                "any web page can upload from the browser of a user; checked only since 2026.12",
            ),
            Self::WebNoTimeout => (
                "SWU-WEB-NO-TIMEOUT",
                None,
                "a client that stops sending blocks other updates",
            ),
            Self::WebNoRoot => (
                "SWU-WEB-NO-ROOT",
                Some(Setting::DocumentRoot),
                "missing, the web server may show the directory where SWUpdate was started",
            ),
            Self::WebListing => (
                "SWU-WEB-LISTING",
                Some(Setting::EnableDirectoryListing),
                "the names of all files below document_root can be read",
            ),
            Self::RunsAsRoot => (
                "SWU-RUNS-AS-ROOT",
                None,
                "no user, a process with network access keeps the rights of SWUpdate",
            ),
            Self::RootGroup => (
                "SWU-ROOT-GROUP",
                None,
                "a user but no groupid, the process keeps the group of SWUpdate",
            ),
            Self::UserByName(setting) => (
                "SWU-USER-BY-NAME",
                Some(*setting),
                "if the system does not know this name, it is ignored without a message",
            ),
            Self::SharedToken => (
                "SWU-SHARED-TOKEN",
                Some(Setting::Gatewaytoken),
                "valid for all devices of the tenant, use a token for each device",
            ),
            Self::SecretInText(setting) => (
                "SWU-SECRET-IN-TEXT",
                Some(*setting),
                "a secret stands in the text, keep the file private",
            ),
            Self::HttpHeaders => (
                "SWU-HTTP-HEADERS",
                Some(Setting::CustomHttpHeaders),
                "sent with each request; if a value is a secret, keep the file private",
            ),
            Self::TokenWithDownload => (
                "SWU-TOKEN-WITH-DOWNLOAD",
                Some(Setting::Usetokentodwl),
                "not false, another server with the images also gets the token; hawkBit needs it",
            ),
            Self::ClientCertificateIncomplete => (
                "SWU-CLIENT-CERTIFICATE",
                None,
                "only one of sslcert and sslkey",
            ),
            Self::CiphersWeak => (
                "SWU-CIPHERS-WEAK",
                Some(Setting::Ciphers),
                "the list names weak ciphers",
            ),
            Self::CiphersSet => (
                "SWU-CIPHERS-SET",
                Some(Setting::Ciphers),
                "the list replaces the defaults of the TLS library, keep it up to date",
            ),
            Self::Command(setting) => (
                "SWU-COMMAND",
                Some(*setting),
                "a program runs, not evaluated",
            ),
            Self::Processes => (
                "SWU-PROCESSES",
                Some(Setting::Processes),
                "SWUpdate starts these programs, not evaluated",
            ),
            Self::ProcessesAsRoot => (
                "SWU-PROCESS-AS-ROOT",
                Some(Setting::Processes),
                "no group with its name sets a user, the program keeps the rights of SWUpdate",
            ),
            Self::PathTemporary(setting) => (
                "SWU-PATH-TEMPORARY",
                Some(*setting),
                "a directory where every user can usually create files",
            ),
            Self::PathUnusual(setting) => (
                "SWU-PATH-UNUSUAL",
                Some(*setting),
                "outside of the installed system, check who can write there",
            ),
            Self::PathUnclear(setting) => (
                "SWU-PATH-UNCLEAR",
                Some(*setting),
                "the path contains .., not evaluated",
            ),
            Self::TraceLog(setting) => (
                "SWU-TRACE-LOG",
                Some(*setting),
                "the log can contain addresses and tokens",
            ),
            Self::BootloaderNone => (
                "SWU-BOOTLOADER-NONE",
                Some(Setting::Bootloader),
                "the boot loader does not learn about updates, no way back by itself",
            ),
            Self::SoftwareMissing => (
                "SWU-SOFTWARE-MISSING",
                None,
                "no group software, nothing was evaluated",
            ),
            Self::NoParts => ("SWU-NO-PARTS", None, "nothing to install was found"),
            Self::HashMissing => (
                "SWU-HASH-MISSING",
                None,
                "no sha256; with signatures SWUpdate refuses the image, else changes go unnoticed",
            ),
            Self::HashInvalid => (
                "SWU-HASH-INVALID",
                Some(Setting::Sha256),
                "not 64 hexadecimal digits",
            ),
            Self::FileMissing => (
                "SWU-FILE-MISSING",
                None,
                "no filename, or its handler is not known to work without one",
            ),
            Self::TypeMissing => (
                "SWU-TYPE-MISSING",
                None,
                "no type, SWUpdate chooses the handler",
            ),
            Self::HandlerUnknown => (
                "SWU-HANDLER-UNKNOWN",
                None,
                "a handler that is not known here, not evaluated",
            ),
            Self::EmbeddedScript => (
                "SWU-EMBEDDED-SCRIPT",
                None,
                "Lua code can change what is installed, not evaluated",
            ),
            Self::Hooks => (
                "SWU-HOOKS",
                None,
                "Lua functions run for this part and can change it, not evaluated",
            ),
            Self::Scripts => (
                "SWU-SCRIPTS",
                None,
                "Lua scripts from the image run, not evaluated",
            ),
            Self::ShellScripts => (
                "SWU-SHELL-SCRIPTS",
                None,
                "shell scripts from the image run, not evaluated; SWUpdate recommends Lua",
            ),
            Self::Executor => (
                "SWU-EXECUTOR",
                None,
                "the part starts a program, not evaluated",
            ),
            Self::Remote => (
                "SWU-REMOTE",
                None,
                "another program installs this part, not evaluated",
            ),
            Self::Forwarded => (
                "SWU-FORWARDED",
                None,
                "the part goes to another device, which has to check it again",
            ),
            Self::Delta => (
                "SWU-DELTA",
                None,
                "content is downloaded; sha256 covers only the header with the hashes",
            ),
            Self::Copied => (
                "SWU-COPIED",
                None,
                "the content comes from the device and has no hash",
            ),
            Self::Partitions => (
                "SWU-PARTITIONS",
                None,
                "the layout of the storage changes, a failure can destroy data",
            ),
            Self::Streamed => (
                "SWU-STREAMED",
                None,
                "written before sha256 is checked, do not write over running software",
            ),
            Self::KeyInText => (
                "SWU-KEY-IN-TEXT",
                Some(Setting::AesKey),
                "a key stands in the text, encrypt sw-description",
            ),
            Self::IvMissing => (
                "SWU-IV-MISSING",
                None,
                "encrypted without its own ivt, equal parts look equal",
            ),
            Self::VersionMissing => (
                "SWU-VERSION-MISSING",
                Some(Setting::Version),
                "missing, devices with a version limit cannot judge the image",
            ),
            Self::VersionCheckIncomplete => (
                "SWU-VERSION-CHECK-INCOMPLETE",
                None,
                "the part is compared by version, but name or version is missing",
            ),
            Self::HardwareNotLimited => (
                "SWU-HARDWARE-NOT-LIMITED",
                None,
                "no hardware-compatibility, the image may be installed on other hardware",
            ),
            Self::HardwarePattern => (
                "SWU-HARDWARE-PATTERN",
                Some(Setting::HardwareCompatibility),
                "the pattern lacks ^ or $ or accepts anything",
            ),
            Self::OneCopy => (
                "SWU-ONE-COPY",
                None,
                "one set of images, running software may be written over",
            ),
            Self::SameTarget => (
                "SWU-SAME-TARGET",
                None,
                "two modes write to the same place",
            ),
            Self::NoSwitch => (
                "SWU-NO-SWITCH",
                None,
                "nothing tells the boot loader what to start after the update",
            ),
            Self::MarkedGood => (
                "SWU-MARKED-GOOD",
                None,
                "a variable ends the test of the new software before it has run",
            ),
            Self::MarkerOff(setting) => (
                "SWU-MARKER-OFF",
                Some(*setting),
                "the boot loader does not see the state of the update",
            ),
        }
    }

    /// Stable code, for example `SWU-HASH-MISSING`.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.parts().0
    }

    /// The setting, for the kinds that name one.
    #[must_use]
    pub const fn setting(&self) -> Option<Setting> {
        self.parts().1
    }
}

/// What to do about a name that is not read in its place.
const fn without_effect(setting: Setting) -> &'static str {
    match setting {
        Setting::DecryptionKey => "only an option is called so, the file needs decryption-key-file",
        Setting::DocumentRootOption => "only an option has this name, the file needs document_root",
        Setting::Port => "only an option has this name, the file needs listening_ports",
        Setting::Userid | Setting::Groupid | Setting::User | Setting::Group => {
            "not read here; suricatta, download and webserver have their own, delta uses download"
        }
        Setting::Loglevel => "read only in globals",
        Setting::Nocheckcert => "not read here, servers written in Lua look at strictssl",
        Setting::Strictssl => "not read here, only servers written in Lua look at it",
        _ => "SWUpdate does not read this name here",
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (_, setting, message) = self.parts();
        if let Some(setting) = setting {
            write!(f, "{setting}: ")?;
        }
        f.write_str(message)
    }
}

/// One finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// Line of the text, counted from 1. The first one if there are several.
    /// `None` if the finding rests on something that is missing in the whole text.
    pub line: Option<u32>,
    /// Another line involved, for example the first of two equal names.
    pub related: Option<u32>,
    /// Number of places, for findings that are reported once.
    pub count: u32,
}

impl Finding {
    /// Line 0 stands for "none".
    pub(crate) const fn new(severity: Severity, kind: FindingKind, line: u32) -> Self {
        Self {
            severity,
            kind,
            line: non_zero(line),
            related: None,
            count: 1,
        }
    }

    pub(crate) const fn related_to(mut self, line: u32) -> Self {
        self.related = non_zero(line);
        self
    }

    pub(crate) const fn counted(mut self, count: u32) -> Self {
        self.count = count;
        self
    }
}

const fn non_zero(line: u32) -> Option<u32> {
    if line == 0 {
        None
    } else {
        Some(line)
    }
}

impl fmt::Display for Finding {
    /// For example `[high] SWU-NAME-REPEATED: line 7: the group already has this
    /// name, libconfig refuses the text (see line 3)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
        }
        write!(f, "{}", self.kind)?;
        if let Some(related) = self.related {
            write!(f, " (see line {related})")?;
        }
        if self.count > 1 {
            write!(f, " ({} places)", self.count)?;
        }
        Ok(())
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence [`highest_severity`](Self::highest_severity). First come findings
/// about the setup and about single lines, then those about the structure, in
/// reading order, then those that need the whole text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: usize,
    highest: Option<Severity>,
}

impl<const N: usize> Findings<N> {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
            highest: None,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        self.highest = self.highest.max(Some(finding.severity));
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The stored findings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// `true` if a finding of this kind is stored. Look at
    /// [`dropped`](Self::dropped) as well.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> bool {
        self.iter().any(|finding| finding.kind == kind)
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing was found, stored or dropped.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && self.dropped == 0
    }

    /// Number of findings that did not fit.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// The highest severity, including dropped findings.
    #[must_use]
    pub const fn highest_severity(&self) -> Option<Severity> {
        self.highest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn messages() {
        assert_eq!(
            Finding::new(Severity::High, FindingKind::NameRepeated, 7)
                .related_to(3)
                .to_string(),
            "[high] SWU-NAME-REPEATED: line 7: \
             the group already has this name, libconfig refuses the text (see line 3)"
        );
        let missing = FindingKind::SettingMissing(Setting::PublicKeyFile);
        assert_eq!(missing.setting(), Some(Setting::PublicKeyFile));
        assert_eq!(
            Finding::new(Severity::High, missing, 0).to_string(),
            "[high] SWU-SETTING-MISSING: public-key-file: \
             missing, signatures cannot be checked unless an option provides it"
        );
        // Says which name is the right one.
        let wrong_name = FindingKind::SettingWithoutEffect(Setting::DocumentRootOption);
        assert_eq!(
            wrong_name.to_string(),
            "document-root: only an option has this name, the file needs document_root"
        );
        assert_eq!(
            Finding::new(Severity::Low, FindingKind::TypeMissing, 4)
                .counted(2)
                .to_string(),
            "[low] SWU-TYPE-MISSING: line 4: \
             no type, SWUpdate chooses the handler (2 places)"
        );
    }

    #[test]
    fn a_full_list_counts_and_remembers_the_severity() {
        let mut none = Findings::<0>::new();
        assert!(none.is_empty());
        none.push(Finding::new(Severity::High, FindingKind::FormatUnknown, 0));
        assert!(!none.is_empty());
        assert_eq!((none.len(), none.dropped()), (0, 1));
        assert_eq!(none.highest_severity(), Some(Severity::High));

        let mut one = Findings::<1>::new();
        one.push(Finding::new(Severity::Info, FindingKind::Delta, 0));
        one.push(Finding::new(Severity::Low, FindingKind::NoParts, 0));
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert!(one.contains(FindingKind::Delta));
        assert!(!one.contains(FindingKind::NoParts));
        assert_eq!(one.highest_severity(), Some(Severity::Low));
    }
}
