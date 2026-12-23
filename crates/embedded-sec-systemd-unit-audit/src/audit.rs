//! The audit of a unit.
//!
//! The files are read twice. The first round finds problems of the text, secrets,
//! settings whose last value counts, and where lists are emptied. The second one
//! evaluates the lines that are left of the lists.

use crate::command::Span;
use crate::exec::{names_terminal, Auditor, Origin};
use crate::listen::ListenKind;
use crate::program::{in_writable_place, is_device, is_writable_directory};
use crate::protection::{Place, Tracker};
use crate::secret;
use crate::syntax::{count_lines, parse_bool, split_unit_words, statement, Line, Reader, Statement};
use crate::{
    Activation, Finding, FindingKind, ImagePurpose, IpVersions, Protection, ProtectionState,
    Protections, Report, Severity, Unit, UnitKind, MAX_FILES, MAX_FILE_LEN, MAX_LINES,
    MAX_LINE_LEN,
};

/// Audits a unit and stores up to `N` findings.
///
/// An empty report means that none of the checks found anything. It does not mean
/// that the unit is safe.
#[must_use]
pub fn audit_unit<const N: usize>(unit: &Unit<'_>, purpose: ImagePurpose) -> Report<N> {
    let mut report = Report::new();
    let protections = visit_findings(unit, purpose, |finding| report.push(finding));
    report.protections = protections;
    report
}

/// Audits a unit and passes every finding to `sink`, without a limit on their
/// number. Returns which protections are on.
pub fn visit_findings(
    unit: &Unit<'_>,
    purpose: ImagePurpose,
    sink: impl FnMut(Finding),
) -> Protections {
    let not_started = unit.activation == Activation::NotStarted;
    let mut auditor = Auditor::new(purpose, not_started, sink);
    let Some(main) = unit.files.first() else {
        auditor.report_text(Severity::High, FindingKind::NotSupplied);
        return Protections::UNCLEAR;
    };
    if unit.files.len() > MAX_FILES {
        auditor.report_text(Severity::High, FindingKind::TooManyFiles);
        return Protections::UNCLEAR;
    }
    if main.is_empty() {
        auditor.file = Some(0);
        auditor.report_text(Severity::Info, FindingKind::Masked);
        return Protections::UNCLEAR;
    }

    let mut buffer = [0u8; MAX_LINE_LEN];
    let mut setup = Setup::new();
    auditor.collect(unit, &mut setup, &mut buffer);
    auditor.other_root = setup.other_root;
    auditor.writable_directory = setup.writable_directory;
    auditor.sulogin_force = setup.sulogin_force;
    let counts = auditor.evaluate(unit, &setup, &mut buffer);
    if unit.activation == Activation::Unknown {
        auditor.report_text(Severity::Info, FindingKind::ActivationUnknown);
    }
    auditor.summarize(unit.kind, &setup, &counts)
}

/// Settings whose values add up until an empty one removes them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum List {
    ExecStart,
    ExecStop,
    ExecCondition,
    ExecStartPre,
    ExecStartPost,
    ExecReload,
    ExecReloadPost,
    ExecStopPre,
    ExecStopPost,
    Listen,
    Environment,
    EnvironmentFile,
    AmbientCapabilities,
    ExecSearchPath,
}

const LISTS: usize = 14;

/// A setting that is evaluated.
#[derive(Clone, Copy)]
enum Key {
    Exec(List),
    Listen(ListenKind),
    /// One of the lists that are neither commands nor addresses.
    Other(List),
    Protect(Protection),
    SetCredential,
    /// The credential comes from elsewhere or is encrypted.
    HiddenCredential,
    ImportCredential,
    StandardInput,
    InputData,
    WorkingDirectory,
    Root,
    OtherNetwork,
    OtherIpc,
    OtherUsers,
    NetworkFilter,
    /// Restricts the protections to `ExecStart`, or gives more access than they leave.
    Exception(Severity),
    Type,
    Accept,
    BindIpv6Only,
    FreeBind,
    SocketMode,
}

/// The type of unit in whose main section a setting is applied.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Service,
    Socket,
    Both,
}

#[rustfmt::skip]
static KEYS: [(&[u8], Scope, Key); 55] = [
    (b"ExecStart", Scope::Service, Key::Exec(List::ExecStart)),
    (b"ExecStop", Scope::Service, Key::Exec(List::ExecStop)),
    (b"ExecCondition", Scope::Service, Key::Exec(List::ExecCondition)),
    (b"ExecStartPre", Scope::Both, Key::Exec(List::ExecStartPre)),
    (b"ExecStartPost", Scope::Both, Key::Exec(List::ExecStartPost)),
    (b"ExecReload", Scope::Service, Key::Exec(List::ExecReload)),
    (b"ExecReloadPost", Scope::Service, Key::Exec(List::ExecReloadPost)),
    (b"ExecStopPre", Scope::Socket, Key::Exec(List::ExecStopPre)),
    (b"ExecStopPost", Scope::Both, Key::Exec(List::ExecStopPost)),
    (b"ListenStream", Scope::Socket, Key::Listen(ListenKind::Stream)),
    (b"ListenSequentialPacket", Scope::Socket, Key::Listen(ListenKind::Stream)),
    (b"ListenDatagram", Scope::Socket, Key::Listen(ListenKind::Datagram)),
    (b"ListenFIFO", Scope::Socket, Key::Listen(ListenKind::File)),
    (b"ListenMessageQueue", Scope::Socket, Key::Listen(ListenKind::File)),
    (b"ListenSpecial", Scope::Socket, Key::Listen(ListenKind::Other)),
    (b"ListenNetlink", Scope::Socket, Key::Listen(ListenKind::Other)),
    (b"ListenUSBFunction", Scope::Socket, Key::Listen(ListenKind::Other)),
    (b"Environment", Scope::Both, Key::Other(List::Environment)),
    (b"EnvironmentFile", Scope::Both, Key::Other(List::EnvironmentFile)),
    (b"AmbientCapabilities", Scope::Both, Key::Other(List::AmbientCapabilities)),
    (b"ExecSearchPath", Scope::Both, Key::Other(List::ExecSearchPath)),
    (b"SetCredential", Scope::Both, Key::SetCredential),
    (b"SetCredentialEncrypted", Scope::Both, Key::HiddenCredential),
    (b"LoadCredential", Scope::Both, Key::HiddenCredential),
    (b"LoadCredentialEncrypted", Scope::Both, Key::HiddenCredential),
    (b"ImportCredential", Scope::Both, Key::ImportCredential),
    (b"StandardInput", Scope::Both, Key::StandardInput),
    (b"StandardInputText", Scope::Both, Key::InputData),
    (b"StandardInputData", Scope::Both, Key::InputData),
    (b"WorkingDirectory", Scope::Both, Key::WorkingDirectory),
    (b"RootDirectory", Scope::Both, Key::Root),
    (b"RootImage", Scope::Both, Key::Root),
    (b"RootMStack", Scope::Both, Key::Root),
    (b"NetworkNamespacePath", Scope::Both, Key::OtherNetwork),
    (b"IPCNamespacePath", Scope::Both, Key::OtherIpc),
    (b"UserNamespacePath", Scope::Both, Key::OtherUsers),
    (b"PermissionsStartOnly", Scope::Service, Key::Exception(Severity::Low)),
    (b"RootDirectoryStartOnly", Scope::Service, Key::Exception(Severity::Low)),
    (b"ReadWritePaths", Scope::Both, Key::Exception(Severity::Info)),
    (b"ExecPaths", Scope::Both, Key::Exception(Severity::Info)),
    (b"BindPaths", Scope::Both, Key::Exception(Severity::Info)),
    (b"DeviceAllow", Scope::Both, Key::Exception(Severity::Info)),
    (b"DelegateNamespaces", Scope::Both, Key::Exception(Severity::Info)),
    (b"Delegate", Scope::Service, Key::Exception(Severity::Info)),
    (b"OpenFile", Scope::Service, Key::Exception(Severity::Info)),
    (b"IPAddressAllow", Scope::Both, Key::NetworkFilter),
    (b"IPAddressDeny", Scope::Both, Key::NetworkFilter),
    (b"SocketBindAllow", Scope::Both, Key::NetworkFilter),
    (b"SocketBindDeny", Scope::Both, Key::NetworkFilter),
    (b"RestrictNetworkInterfaces", Scope::Both, Key::NetworkFilter),
    (b"Type", Scope::Service, Key::Type),
    (b"Accept", Scope::Socket, Key::Accept),
    (b"BindIPv6Only", Scope::Socket, Key::BindIpv6Only),
    (b"FreeBind", Scope::Socket, Key::FreeBind),
    (b"SocketMode", Scope::Socket, Key::SocketMode),
];

impl Key {
    /// Finds a setting of the main section of a unit.
    fn of(name: &[u8], kind: UnitKind) -> Option<Self> {
        let other = match kind {
            UnitKind::Service => Scope::Socket,
            UnitKind::Socket => Scope::Service,
        };
        KEYS.iter()
            .find(|(known, scope, _)| *known == name && *scope != other)
            .map(|(_, _, key)| *key)
            .or_else(|| {
                Protection::ALL
                    .into_iter()
                    .find(|protection| protection.key().as_bytes() == name)
                    .map(Self::Protect)
            })
    }

    /// Whether the name is one that is evaluated, in whatever section and letter
    /// case.
    fn is_known(name: &[u8]) -> bool {
        KEYS.iter().any(|(known, _, _)| known.eq_ignore_ascii_case(name))
            || Protection::ALL
                .iter()
                .any(|protection| protection.key().as_bytes().eq_ignore_ascii_case(name))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    /// In front of the first section.
    Missing,
    Unit,
    /// `[Service]` or `[Socket]`, as the type of the unit.
    Main,
    Install,
    /// Unknown, or meant for other programs.
    Ignored,
}

/// What a line is.
enum Entry {
    TooLong,
    Section,
    UnknownSection,
    /// Starts with a bracket, but the name cannot be read. Which section follows is
    /// not known; the one before is kept.
    BrokenSection,
    Invalid,
    Setting {
        section: Section,
        key: Span,
        value: Span,
    },
}

/// Reads the lines of a file and keeps track of the section.
struct Entries<'a> {
    reader: Reader<'a>,
    kind: UnitKind,
    section: Section,
}

impl<'a> Entries<'a> {
    fn new(bytes: &'a [u8], kind: UnitKind) -> Self {
        Self {
            reader: Reader::new(bytes),
            kind,
            section: Section::Missing,
        }
    }

    fn next(&mut self, buffer: &mut [u8]) -> Option<(Line, Entry)> {
        let line = self.reader.next(buffer)?;
        if line.notes.too_long {
            return Some((line, Entry::TooLong));
        }
        let text = buffer.get(..line.len).unwrap_or_default();
        let entry = match statement(text) {
            Statement::Section(_) if core::str::from_utf8(text).is_err() => Entry::BrokenSection,
            Statement::Section(name) => {
                let name = name.of(text);
                let main: &[u8] = match self.kind {
                    UnitKind::Service => b"Service",
                    UnitKind::Socket => b"Socket",
                };
                self.section = if name == b"Unit" {
                    Section::Unit
                } else if name == main {
                    Section::Main
                } else if name == b"Install" {
                    Section::Install
                } else {
                    Section::Ignored
                };
                if self.section == Section::Ignored && !name.starts_with(b"X-") {
                    Entry::UnknownSection
                } else {
                    Entry::Section
                }
            }
            Statement::BrokenSection => Entry::BrokenSection,
            Statement::Other => Entry::Invalid,
            Statement::Setting { key, value } => Entry::Setting {
                section: self.section,
                key,
                value,
            },
        };
        Some((line, entry))
    }
}

/// What the first round collects.
struct Setup {
    /// `StandardInput`. `None` if it is not set.
    input: Option<Origin>,
    /// The input is written in the unit itself.
    input_data: bool,
    oneshot: bool,
    versions: IpVersions,
    open_to_all: bool,
    per_connection: Option<bool>,
    free_bind: Option<Place>,
    other_root: bool,
    writable_directory: bool,
    sulogin_force: bool,
    network_filter: bool,
    conditional: bool,
    /// A part of the files was not evaluated, or systemd may not apply it.
    incomplete: bool,
    /// systemd may not apply the line that is being collected. It must not hide
    /// anything that earlier lines do.
    doubtful: bool,
    tracker: Tracker,
    /// Whether a list has lines that count. Indexed by `List`.
    filled: [bool; LISTS],
    /// Position of the last line that empties a list, counted through all files.
    emptied: [u32; LISTS],
}

impl Setup {
    const fn new() -> Self {
        Self {
            input: None,
            input_data: false,
            oneshot: false,
            versions: IpVersions::V6AndUsuallyV4,
            // 0666 is the default.
            open_to_all: true,
            per_connection: Some(false),
            free_bind: None,
            other_root: false,
            writable_directory: false,
            sulogin_force: false,
            network_filter: false,
            conditional: false,
            incomplete: false,
            doubtful: false,
            tracker: Tracker::new(),
            filled: [false; LISTS],
            emptied: [0; LISTS],
        }
    }

    fn origin(&self) -> Origin {
        match self.input {
            Some(origin) => origin,
            None if self.input_data => Origin::Unclear,
            None => Origin::Nothing,
        }
    }

    /// Whether a line at this position is still in the list.
    fn counts(&self, list: List, position: u32) -> bool {
        self.emptied
            .get(list as usize)
            .is_some_and(|&emptied| position > emptied)
    }

    /// Adds a line to a list, or empties the list. Returns whether this removes
    /// earlier lines. A doubtful line removes none.
    fn add(&mut self, list: List, is_empty: bool, position: u32) -> bool {
        if is_empty && self.doubtful {
            return false;
        }
        let mut removes = false;
        if let Some(filled) = self.filled.get_mut(list as usize) {
            removes = is_empty && *filled;
            *filled = !is_empty;
        }
        if is_empty {
            if let Some(emptied) = self.emptied.get_mut(list as usize) {
                *emptied = position;
            }
        }
        removes
    }
}

/// What the second round counts.
#[derive(Default)]
struct Counts {
    start: usize,
    stop: usize,
    addresses: usize,
}

fn has_valid_size(bytes: &[u8]) -> bool {
    bytes.len() <= MAX_FILE_LEN && count_lines(bytes) <= MAX_LINES
}

/// Reads the value of `StandardInput`. `None` if it is unknown.
fn read_input(value: &[u8]) -> Option<Origin> {
    if let Some(path) = value.strip_prefix(b"file:") {
        return Some(if path == b"/dev/null" {
            Origin::Nothing
        } else if names_terminal(path) {
            Origin::Console
        } else if is_device(path) || path.contains(&b'%') {
            Origin::Unclear
        } else {
            Origin::File {
                writable: in_writable_place(path),
            }
        });
    }
    match value {
        b"null" => Some(Origin::Nothing),
        b"tty" | b"tty-force" | b"tty-fail" | b"tty-graceful" => Some(Origin::Console),
        b"socket" | b"fd" => Some(Origin::Network),
        b"data" | b"broker" | b"broker-log" => Some(Origin::Unclear),
        _ if value.starts_with(b"fd:") => Some(Origin::Network),
        _ => None,
    }
}

/// Reads a mode in octal. Returns whether every user can connect.
fn read_mode(value: &[u8]) -> Option<bool> {
    let is_octal = value.iter().all(|byte| (b'0'..=b'7').contains(byte));
    let valid = is_octal && value.len() <= 5;
    // The last digit holds the rights of others.
    let last = value.last().filter(|_| valid)?;
    Some((*last - b'0') & 0o2 != 0)
}

/// Whether an assignment names a directory or file in which others can write, for
/// a variable that says where programs and libraries are.
fn is_writable_search_path(word: &[u8]) -> bool {
    let mut parts = word.splitn(2, |&byte| byte == b'=');
    let name = parts.next().unwrap_or_default();
    let known: [&[u8]; 10] = [
        b"PATH",
        b"LD_PRELOAD",
        b"LD_LIBRARY_PATH",
        b"LD_AUDIT",
        b"PYTHONPATH",
        b"PERL5LIB",
        b"LUA_PATH",
        b"NODE_PATH",
        b"BASH_ENV",
        b"ENV",
    ];
    known.contains(&name) && parts.next().is_some_and(is_writable_list)
}

/// Whether a part of a list of paths is in a place in which others can write.
fn is_writable_list(paths: &[u8]) -> bool {
    paths
        .split(|byte| b": ;".contains(byte))
        .any(is_writable_directory)
}

/// Name and value of a credential. The value is empty if there is none.
fn split_credential(value: &[u8]) -> (&[u8], &[u8]) {
    let mut parts = value.splitn(2, |&byte| byte == b':');
    let name = parts.next().unwrap_or_default();
    (name, parts.next().unwrap_or_default())
}

/// Credentials that make agetty or login ask for no password.
const LOGIN_CREDENTIALS: [&[u8]; 2] = [b"agetty.autologin", b"login.noauth"];

fn skips_password(credential: &[u8]) -> bool {
    LOGIN_CREDENTIALS.contains(&credential)
}

/// Whether `ImportCredential` can bring in one of these credentials: `NAME`, or
/// `START*`, each with a new name or a new start of the name behind a colon.
fn may_skip_password(value: &[u8]) -> bool {
    let (source, renamed) = split_credential(value);
    let start = source.strip_suffix(b"*");
    let name = if renamed.is_empty() {
        start.unwrap_or(source)
    } else {
        renamed
    };
    LOGIN_CREDENTIALS
        .iter()
        .any(|known| *known == name || (start.is_some() && known.starts_with(name)))
}

impl<F: FnMut(Finding)> Auditor<F> {
    /// The first round.
    fn collect(&mut self, unit: &Unit<'_>, setup: &mut Setup, buffer: &mut [u8]) {
        let mut position = 0u32;
        for (file, bytes) in unit.files.iter().enumerate() {
            self.file = Some(file);
            self.line = None;
            if !has_valid_size(bytes) {
                setup.incomplete = true;
                self.report_text(Severity::High, FindingKind::TooLarge);
                continue;
            }
            let mut carriage_return = false;
            let mut outside_section = false;
            // Whether systemd may read the rest of the file in another way.
            let mut doubtful = false;
            let mut entries = Entries::new(bytes, unit.kind);
            while let Some((line, entry)) = entries.next(buffer) {
                position = position.saturating_add(1);
                self.line = Some(line.number);
                if line.notes.carriage_return && !carriage_return {
                    carriage_return = true;
                    self.report_text(Severity::Medium, FindingKind::CarriageReturn);
                }
                if line.notes.nul {
                    self.report_text(Severity::High, FindingKind::NulByte);
                }
                let divided = line.notes.split && !line.notes.nul && !doubtful;
                if line.notes.unclear || divided {
                    self.report_text(Severity::Medium, FindingKind::LineUnclear);
                }
                doubtful |= line.notes.split;
                setup.incomplete |= doubtful;
                let Some(text) = buffer.get_mut(..line.len) else {
                    continue;
                };
                let is_text = line.notes.too_long || core::str::from_utf8(text).is_ok();
                if !is_text {
                    self.report_text(Severity::Medium, FindingKind::InvalidText);
                }
                match entry {
                    Entry::TooLong => {
                        // It can be the start of a section.
                        doubtful = true;
                        setup.incomplete = true;
                        self.report_text(Severity::High, FindingKind::LongLine);
                    }
                    Entry::BrokenSection => {
                        doubtful = true;
                        setup.incomplete = true;
                        self.report_text(Severity::Medium, FindingKind::LineInvalid);
                    }
                    Entry::Section => {}
                    Entry::UnknownSection => {
                        self.report_text(Severity::Medium, FindingKind::SectionUnknown);
                    }
                    Entry::Invalid => {
                        self.report_text(Severity::Medium, FindingKind::LineInvalid);
                    }
                    Entry::Setting {
                        section: Section::Missing,
                        ..
                    } => {
                        if !outside_section {
                            outside_section = true;
                            self.report_text(Severity::Medium, FindingKind::OutsideSection);
                        }
                    }
                    Entry::Setting {
                        section: Section::Ignored,
                        ..
                    } => {}
                    Entry::Setting {
                        section,
                        key,
                        value,
                    } => {
                        let name = key.of(text);
                        let is_condition =
                            name.starts_with(b"Condition") || name.starts_with(b"Assert");
                        let known = Key::of(name, unit.kind).filter(|_| section == Section::Main);
                        if let Some(key) = known {
                            if let Some(value) = text.get_mut(value.start..value.end) {
                                let place = Place {
                                    file,
                                    line: line.number,
                                };
                                setup.doubtful = doubtful || !is_text;
                                setup.incomplete |= setup.doubtful;
                                self.collect_setting(setup, key, value, place, position);
                            }
                        } else if Key::is_known(name) {
                            self.report_text(Severity::Medium, FindingKind::KeyNotApplied);
                        } else if section == Section::Unit && is_condition {
                            setup.conditional |= value.start < value.end;
                        }
                    }
                }
            }
        }
    }

    fn collect_setting(
        &mut self,
        setup: &mut Setup,
        key: Key,
        value: &mut [u8],
        place: Place,
        position: u32,
    ) {
        let is_empty = value.is_empty();
        let mut valid = true;
        match key {
            Key::Exec(list) | Key::Other(list) => {
                if setup.add(list, is_empty, position) {
                    self.report_text(Severity::Info, FindingKind::ListReset);
                }
                match key {
                    Key::Exec(_) => valid = self.look_for_secrets(value, true, setup),
                    _ if list == List::Environment => {
                        setup.sulogin_force &= !is_empty || setup.doubtful;
                        valid = self.look_for_secrets(value, false, setup);
                    }
                    _ => {}
                }
            }
            Key::Listen(kind) => {
                // Only these three are said to empty the list.
                valid = !is_empty || matches!(kind, ListenKind::Stream | ListenKind::Datagram);
                if valid && setup.add(List::Listen, is_empty, position) {
                    self.report_text(Severity::Info, FindingKind::ListReset);
                }
            }
            Key::Protect(protection) => setup.tracker.assign(protection, value, place),
            Key::SetCredential => {
                let (name, value) = split_credential(value);
                if secret::in_credential(name, value) {
                    self.report_text(Severity::Medium, FindingKind::SecretLike);
                }
            }
            Key::HiddenCredential | Key::ImportCredential => {}
            Key::StandardInput => {
                let input = if is_empty { None } else { read_input(value) };
                valid = is_empty || input.is_some();
                let gives_access = matches!(setup.input, Some(Origin::Console | Origin::Network));
                if !(setup.doubtful && gives_access) {
                    setup.input = if valid { input } else { Some(Origin::Unclear) };
                }
            }
            Key::InputData => setup.input_data = !is_empty,
            Key::WorkingDirectory => {
                let path = value.strip_prefix(b"-").unwrap_or(value);
                setup.writable_directory &= setup.doubtful;
                setup.writable_directory |= is_writable_directory(path);
            }
            Key::Root => {
                if !is_empty && *value != b"/"[..] {
                    setup.other_root = true;
                    self.report(Severity::Info, FindingKind::OtherRoot);
                    if in_writable_place(value.strip_prefix(b"-").unwrap_or(value)) {
                        self.writable_place();
                    }
                }
            }
            Key::OtherNetwork => setup.tracker.other_network = !is_empty,
            Key::OtherIpc => setup.tracker.other_ipc = !is_empty,
            Key::OtherUsers => setup.tracker.other_users = !is_empty,
            Key::Exception(severity) => {
                if !is_empty && parse_bool(value) != Some(false) {
                    self.report(severity, FindingKind::ExceptionNotJudged);
                }
            }
            Key::NetworkFilter => {
                if !is_empty && !setup.network_filter {
                    setup.network_filter = true;
                    self.report(Severity::Info, FindingKind::NetworkFilterNotJudged);
                }
            }
            Key::Type => setup.oneshot = *value == b"oneshot"[..],
            Key::Accept => {
                setup.per_connection = parse_bool(value);
                valid = setup.per_connection.is_some();
            }
            Key::BindIpv6Only => {
                setup.versions = match &*value {
                    b"both" => IpVersions::Both,
                    b"ipv6-only" => IpVersions::V6,
                    _ => IpVersions::V6AndUsuallyV4,
                };
                valid = matches!(&*value, b"default" | b"both" | b"ipv6-only");
            }
            Key::FreeBind => {
                let on = parse_bool(value);
                setup.free_bind = on.filter(|&on| on).map(|_| place);
                valid = on.is_some();
            }
            Key::SocketMode => {
                let open = read_mode(value);
                setup.open_to_all = setup.doubtful || open.unwrap_or(true);
                valid = open.is_some();
            }
        }
        if !valid {
            self.report_text(Severity::Medium, FindingKind::ValueUnclear);
        }
    }

    /// Looks for secrets in commands or in assignments. Returns whether the words
    /// of assignments are clear; for commands the second round says so.
    fn look_for_secrets(&mut self, value: &mut [u8], commands: bool, setup: &mut Setup) -> bool {
        let mut start = 0usize;
        let mut has_secret = false;
        let mut clear = true;
        while start < value.len() {
            let found = split_unit_words(value, start, commands);
            start = found.next;
            has_secret |= secret::in_words(value, &found.words);
            if !commands {
                clear &= !found.unclear && !found.words.incomplete;
                for word in (0..found.words.len()).filter_map(|index| found.words.get(index)) {
                    if let Some(force) = word.of(value).strip_prefix(b"SYSTEMD_SULOGIN_FORCE=") {
                        setup.sulogin_force &= setup.doubtful;
                        setup.sulogin_force |= parse_bool(force) != Some(false);
                    }
                }
            }
        }
        if has_secret {
            self.report_text(Severity::Medium, FindingKind::SecretLike);
        }
        clear
    }

    /// The second round. Lines are counted as in the first one.
    fn evaluate(&mut self, unit: &Unit<'_>, setup: &Setup, buffer: &mut [u8]) -> Counts {
        let mut counts = Counts::default();
        let mut position = 0u32;
        for (file, bytes) in unit.files.iter().enumerate() {
            if !has_valid_size(bytes) {
                continue;
            }
            self.file = Some(file);
            let mut entries = Entries::new(bytes, unit.kind);
            while let Some((line, entry)) = entries.next(buffer) {
                position = position.saturating_add(1);
                self.line = Some(line.number);
                let Entry::Setting {
                    section: Section::Main,
                    key,
                    value,
                } = entry
                else {
                    continue;
                };
                let Some(key) = Key::of(key.of(buffer), unit.kind) else {
                    continue;
                };
                match buffer.get_mut(value.start..value.end) {
                    Some(value) if !value.is_empty() => {
                        self.evaluate_setting(setup, key, value, position, &mut counts);
                    }
                    _ => {}
                }
            }
        }
        self.file = None;
        self.line = None;
        counts
    }

    fn evaluate_setting(
        &mut self,
        setup: &Setup,
        key: Key,
        value: &mut [u8],
        position: u32,
        counts: &mut Counts,
    ) {
        match key {
            Key::Exec(list) if setup.counts(list, position) => {
                let count = self.check_exec(value, setup.origin());
                match list {
                    List::ExecStart => counts.start = counts.start.saturating_add(count),
                    List::ExecStop => counts.stop = counts.stop.saturating_add(count),
                    _ => {}
                }
            }
            Key::Listen(kind) if setup.counts(List::Listen, position) => {
                counts.addresses = counts.addresses.saturating_add(1);
                self.check_listen(kind, value, setup.versions, setup.open_to_all);
            }
            Key::Other(list) if setup.counts(list, position) => self.evaluate_list(list, value),
            Key::SetCredential => {
                if skips_password(split_credential(value).0) {
                    self.login(Origin::Console, true);
                }
            }
            Key::HiddenCredential => {
                if skips_password(split_credential(value).0) {
                    self.unclear();
                }
            }
            Key::ImportCredential => {
                if may_skip_password(value) {
                    self.unclear();
                }
            }
            _ => {}
        }
    }

    fn evaluate_list(&mut self, list: List, value: &mut [u8]) {
        match list {
            List::Environment => {
                let words = split_unit_words(value, 0, false).words;
                let writable = (0..words.len())
                    .filter_map(|index| words.get(index))
                    .any(|word| is_writable_search_path(word.of(value)));
                if writable {
                    self.writable_place();
                }
            }
            List::EnvironmentFile => {
                let path = value.strip_prefix(b"-").unwrap_or(value);
                if in_writable_place(path) {
                    self.writable_place();
                }
                self.report(Severity::Info, FindingKind::EnvironmentFile);
            }
            List::ExecSearchPath => {
                if is_writable_list(value) {
                    self.writable_place();
                }
            }
            List::AmbientCapabilities => {
                let nearly_all = value.starts_with(b"~");
                let severity = if nearly_all {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                self.report(severity, FindingKind::GrantsCapabilities { nearly_all });
            }
            _ => {}
        }
    }

    fn report_at(&mut self, place: Option<Place>, severity: Severity, kind: FindingKind) {
        self.file = place.map(|place| place.file);
        self.line = place.map(|place| place.line);
        self.report(severity, kind);
    }

    /// Findings about the whole unit.
    fn summarize(&mut self, kind: UnitKind, setup: &Setup, counts: &Counts) -> Protections {
        if setup.conditional {
            self.report_at(None, Severity::Info, FindingKind::Conditional);
        }
        let protections = setup.tracker.protections();
        self.summarize_protections(setup, &protections);
        match kind {
            UnitKind::Service => self.summarize_service(setup, counts, &protections),
            UnitKind::Socket => {
                if let Some(place) = setup.free_bind {
                    self.report_at(Some(place), Severity::Info, FindingKind::FreeBind);
                }
                if counts.addresses == 0 && !setup.incomplete {
                    self.report_at(None, Severity::Medium, FindingKind::NoAddress);
                }
                let per_connection = setup.per_connection;
                let kind = FindingKind::StartsService { per_connection };
                self.report_at(None, Severity::Info, kind);
            }
        }
        if setup.incomplete {
            Protections::UNCLEAR
        } else {
            protections
        }
    }

    fn summarize_protections(&mut self, setup: &Setup, protections: &Protections) {
        for summary in setup.tracker.summaries(protections) {
            let protection = summary.protection;
            let (severity, kind) = match summary.state {
                ProtectionState::Cancelled => (
                    Severity::Medium,
                    FindingKind::ProtectionCancelled(protection),
                ),
                ProtectionState::Unclear => {
                    (Severity::Medium, FindingKind::ProtectionUnclear(protection))
                }
                ProtectionState::On if summary.widened => {
                    (Severity::Low, FindingKind::ProtectionWidened(protection))
                }
                // For the user there is a finding of its own.
                ProtectionState::Off if protection != Protection::User => {
                    (Severity::Info, FindingKind::ProtectionOff(protection))
                }
                _ => continue,
            };
            self.report_at(summary.place, severity, kind);
        }
    }

    fn summarize_service(&mut self, setup: &Setup, counts: &Counts, protections: &Protections) {
        if setup.incomplete {
            return;
        }
        if counts.start > 1 && !setup.oneshot {
            self.report_at(None, Severity::Medium, FindingKind::SeveralCommands);
        }
        if counts.start == 0 && counts.stop == 0 {
            self.report_at(None, Severity::Medium, FindingKind::NoCommand);
        }
        let is_missing = |state: ProtectionState| {
            matches!(
                state,
                ProtectionState::NotSet | ProtectionState::Off | ProtectionState::Cancelled
            )
        };
        if is_missing(protections.state(Protection::User)) {
            // As for programs that inetd starts.
            let severity = if setup.origin() == Origin::Network {
                Severity::Medium
            } else {
                Severity::Info
            };
            self.report_at(None, severity, FindingKind::RunsAsRoot);
        }
        let has_none = protections
            .iter()
            .all(|(protection, state)| protection == Protection::User || is_missing(state));
        if has_none {
            self.report_at(None, Severity::Info, FindingKind::NoProtection);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_indices_fit() {
        assert_eq!(List::ExecSearchPath as usize, LISTS - 1);
    }

    #[test]
    fn keys_by_type_of_unit() {
        assert!(matches!(
            Key::of(b"ExecStart", UnitKind::Service),
            Some(Key::Exec(List::ExecStart))
        ));
        assert!(Key::of(b"ExecStart", UnitKind::Socket).is_none());
        assert!(Key::of(b"Accept", UnitKind::Service).is_none());
        assert!(Key::of(b"PrivateTmp", UnitKind::Socket).is_some());
        assert!(Key::of(b"privatetmp", UnitKind::Service).is_none());
        assert!(Key::is_known(b"privatetmp"));
        assert!(Key::is_known(b"EXECSTART"));
        assert!(!Key::is_known(b"Restart"));
    }

    #[test]
    fn imported_credentials() {
        for value in [
            "agetty.autologin",
            "agetty.*",
            "*",
            "login.noauth*",
            "a:login.noauth",
            "a.*:agetty.",
        ] {
            assert!(may_skip_password(value.as_bytes()), "{value}");
        }
        for value in ["agetty", "agetty.x*", "agetty.*:a.", "agetty.autologin:a", "a:agetty."] {
            assert!(!may_skip_password(value.as_bytes()), "{value}");
        }
    }

    #[test]
    fn modes() {
        for (value, expected) in [
            ("0666", Some(true)),
            ("0660", Some(false)),
            ("600", Some(false)),
            ("0664", Some(false)),
            ("2", Some(true)),
            ("", None),
            ("0668", None),
            ("rw", None),
            ("000666", None),
        ] {
            assert_eq!(read_mode(value.as_bytes()), expected);
        }
    }

    #[test]
    fn inputs() {
        for (value, expected) in [
            ("null", Some(Origin::Nothing)),
            ("tty-force", Some(Origin::Console)),
            ("socket", Some(Origin::Network)),
            ("fd:x", Some(Origin::Network)),
            ("file:/dev/null", Some(Origin::Nothing)),
            ("file:/dev/ttyS0", Some(Origin::Console)),
            ("file:/tmp/x", Some(Origin::File { writable: true })),
            ("file:/etc/x", Some(Origin::File { writable: false })),
            ("file:/dev/%i", Some(Origin::Unclear)),
            ("data", Some(Origin::Unclear)),
            ("TTY", None),
        ] {
            assert!(read_input(value.as_bytes()) == expected);
        }
    }

    #[test]
    fn search_paths() {
        assert!(is_writable_search_path(b"LD_PRELOAD=/tmp/x.so"));
        assert!(is_writable_search_path(b"PATH=/usr/bin:/tmp"));
        assert!(!is_writable_search_path(b"PATH=/usr/bin"));
        assert!(!is_writable_search_path(b"TMPDIR=/tmp"));
    }
}
