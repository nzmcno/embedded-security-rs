//! Findings about `swupdate.cfg`.

use crate::address::{protection, Protection};
use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::path::{place, place_of_command, Place};
use crate::reader::{Event, Kind, Reader, Shape, Value, MAX_DEPTH};
use crate::setting::{self, Entry, Form, Section, Setting};
use crate::setup::{Setup, Signatures, SwupdateVersion, UpdateServer};
use crate::text::{self, Text};
use crate::values::{
    check, digits, invalid, is_too_new, without_effect, Held, Names, Settings, Tally,
};

/// Three advisories about signatures made with certificates were repaired here.
const CMS_REPAIRED: SwupdateVersion = SwupdateVersion::new(2026, 5, 2);
/// The first version that reads `update-type-required` and `digest-provider`.
const TYPES_ADDED: SwupdateVersion = SwupdateVersion::new(2025, 12, 0);
/// The first version with rights for the sockets, users by name, revocation lists,
/// a check of the origin and a second web server.
const RIGHTS_ADDED: SwupdateVersion = SwupdateVersion::new(2026, 12, 0);

/// Programs in `processes`, and groups that may belong to them, that are compared.
const MAX_PROGRAMS: usize = 16;
/// The largest number of a user or group. The next one means "no change".
const MAX_ID: i64 = 0xFFFF_FFFE;

pub(crate) fn audit(text: &[u8], setup: Setup, report: &mut Report<'_>) {
    setup.audit(report);
    let Some(text) = text::inspect(text, report) else {
        return;
    };
    let mut reader = Reader::new(text, Kind::Config);
    let mut config = Config::new(setup);
    while let Some((event, line)) = reader.next(report) {
        config.read(event, line, report);
    }
    config.finish(report);
}

/// What the group or list is that is open.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Node {
    Top,
    /// A group with settings. They do not stand inside of each other.
    Section(Section),
    UpdateTypes,
    /// The list `custom-http-headers`.
    Headers,
    /// The list `processes`.
    Programs,
    /// An entry of it.
    Program,
    /// Something in such an entry, or in the list where no entry belongs.
    InProgram,
    /// Names and values are free here, or not known.
    Free,
}

/// The lowest version that a group sets.
#[derive(Clone, Copy)]
enum Limit {
    Missing,
    /// All versions satisfy it.
    Zero(u32),
    Set,
    /// There is a finding about the value.
    Unclear,
}

/// Whether a group gives a process a user and a group other than those of SWUpdate.
#[derive(Clone, Copy)]
struct Rights {
    has_user: bool,
    has_group: bool,
}

impl Rights {
    const OF_SWUPDATE: Self = Self {
        has_user: false,
        has_group: false,
    };
}

/// The rights of all processes that take part in updates.
struct Processes {
    /// Without a user of their own.
    root: Tally,
    /// With a user, but without a group.
    root_group: Tally,
    /// With a user.
    own_user: Tally,
    /// With both.
    own_group: Tally,
}

impl Processes {
    const NONE: Self = Self {
        root: Tally::NONE,
        root_group: Tally::NONE,
        own_user: Tally::NONE,
        own_group: Tally::NONE,
    };

    fn add(&mut self, rights: Rights, line: u32) {
        if !rights.has_user {
            self.root.add(line);
            return;
        }
        self.own_user.add(line);
        if rights.has_group {
            self.own_group.add(line);
        } else {
            self.root_group.add(line);
        }
    }
}

/// A group whose name is that of a program in `processes`, or unknown.
#[derive(Clone, Copy)]
struct Group<'a> {
    name: Text<'a>,
    line: u32,
    rights: Rights,
    unknown_names: Tally,
}

/// The rights of a socket that not everybody can use.
#[derive(Clone, Copy)]
struct Socket {
    line: u32,
    /// Its group can use it.
    is_for_group: bool,
    /// This group is set, and it is not root. Else it is the one of SWUpdate.
    has_group: bool,
}

struct Config<'a> {
    setup: Setup,
    nodes: [Node; MAX_DEPTH + 1],
    depth: usize,
    /// The settings of the section that is open.
    settings: Settings<'a>,
    section_line: u32,
    /// The name of an unknown group that is open, and its unknown names.
    group_name: Option<Text<'a>>,
    group_unknown: Tally,
    groups: [Option<Group<'a>>; MAX_PROGRAMS],
    /// The name of the entry of `processes` that is open.
    program_name: Option<Text<'a>>,
    program_line: u32,
    programs: [Option<(Text<'a>, u32)>; MAX_PROGRAMS],
    /// Programs that keep the rights of SWUpdate.
    root_programs: Tally,
    has_globals: bool,
    limit: Limit,
    is_type_required: bool,
    types: Tally,
    /// Entries of `update-types` without a lowest version of their own.
    types_without_limit: Tally,
    /// Those of them that set `0`.
    types_with_zero: Tally,
    /// The control socket and the progress socket.
    sockets: [Option<Socket>; 2],
    /// Settings and line of `suricatta`.
    suricatta: Option<(Names, u32)>,
    /// The same for `hawkbit` and `wfx`, which are read after it.
    later: [Option<(Names, u32)>; 2],
    download: Option<Rights>,
    delta_line: u32,
    /// Groups that are read by the process of `suricatta`.
    in_suricatta: Tally,
    processes: Processes,
    headers: Tally,
    placeholders: Tally,
}

impl<'a> Config<'a> {
    fn new(setup: Setup) -> Self {
        Self {
            setup,
            nodes: [Node::Top; MAX_DEPTH + 1],
            depth: 0,
            settings: Settings::EMPTY,
            section_line: 0,
            group_name: None,
            group_unknown: Tally::NONE,
            groups: [None; MAX_PROGRAMS],
            program_name: None,
            program_line: 0,
            programs: [None; MAX_PROGRAMS],
            root_programs: Tally::NONE,
            has_globals: false,
            limit: Limit::Missing,
            is_type_required: false,
            types: Tally::NONE,
            types_without_limit: Tally::NONE,
            types_with_zero: Tally::NONE,
            sockets: [None; 2],
            suricatta: None,
            later: [None; 2],
            download: None,
            delta_line: 0,
            in_suricatta: Tally::NONE,
            processes: Processes::NONE,
            headers: Tally::NONE,
            placeholders: Tally::NONE,
        }
    }

    fn read(&mut self, event: Event<'a>, line: u32, report: &mut Report<'_>) {
        let node = self.nodes[self.depth.min(MAX_DEPTH)];
        match event {
            Event::Open(name, shape) => {
                let inner = self.open(node, name, shape, line, report);
                if matches!(inner, Node::Section(_)) {
                    self.settings = Settings::EMPTY;
                    self.section_line = line;
                }
                self.depth = self.depth.saturating_add(1).min(MAX_DEPTH);
                self.nodes[self.depth.min(MAX_DEPTH)] = inner;
            }
            Event::Close => {
                self.depth = self.depth.saturating_sub(1);
                match node {
                    Node::Section(section) => self.judge(section, report),
                    Node::Program => self.end_program(),
                    _ => {}
                }
            }
            Event::Scalar(name, value) => {
                if matches!(value, Value::Text(text) if text.is_placeholder()) {
                    self.placeholders.add(line);
                }
                self.scalar(node, name, value, line, report);
            }
        }
    }

    fn open(
        &mut self,
        node: Node,
        name: Option<Text<'a>>,
        shape: Shape,
        line: u32,
        report: &mut Report<'_>,
    ) -> Node {
        match (node, name) {
            (Node::Top, Some(name)) => {
                if let Some(node) = self.section(name, shape, line, report) {
                    return node;
                }
            }
            (Node::Section(section), Some(name)) => {
                match setting::find(name, section) {
                    Some(entry) if !entry.is_read_in(section) => {
                        report(without_effect(entry.setting, line));
                    }
                    Some(entry) if entry.form == Form::Block => {}
                    // SWUpdate ignores it, so an earlier value does not count either.
                    Some(entry) => {
                        report(invalid(entry.setting, line));
                        self.settings.replace(entry.setting, None, line);
                    }
                    None => self.unknown_name(section, line, report),
                }
                return Node::Free;
            }
            (Node::UpdateTypes, None) if shape == Shape::Group => {
                return Node::Section(Section::UpdateType);
            }
            (Node::Headers, None) if shape == Shape::Group => {
                return Node::Section(Section::Header);
            }
            (Node::Programs, None) if shape == Shape::Group => {
                self.program_name = None;
                self.program_line = line;
                return Node::Program;
            }
            (Node::Programs | Node::Program | Node::InProgram, _) => return Node::InProgram,
            (Node::Free, _) => return node,
            _ => {}
        }
        section_unknown(line, report);
        Node::Free
    }

    /// A section that this crate knows, if it has the right shape, or one that may
    /// belong to a program.
    fn section(
        &mut self,
        name: Text<'a>,
        shape: Shape,
        line: u32,
        report: &mut Report<'_>,
    ) -> Option<Node> {
        if name.is_one_of(&["identify", "logcolors", "versions"]) {
            return Some(Node::Free);
        }
        let is_group = shape == Shape::Group;
        if let Some(entry) = setting::find(name, Section::Top) {
            let is_new = is_too_new(entry, Section::Top, line, self.setup, report);
            let section = match entry.setting {
                Setting::Processes => {
                    let kind = FindingKind::Processes;
                    report(Finding::new(Severity::Info, kind, line));
                    return Some(Node::Programs);
                }
                // Limits that are not read are no protection.
                Setting::UpdateTypes if is_new => return Some(Node::Free),
                Setting::UpdateTypes => return (!is_group).then_some(Node::UpdateTypes),
                Setting::CustomHttpHeaders => return (!is_group).then_some(Node::Headers),
                // Other groups are judged all the same, since they can hold secrets.
                Setting::Delta => Section::Delta,
                Setting::Thingsboard => Section::Thingsboard,
                _ => Section::Wfx,
            };
            return is_group.then_some(Node::Section(section));
        }
        if !is_group {
            return None;
        }
        let section = [
            ("globals", Section::Globals),
            ("suricatta", Section::Suricatta),
            ("hawkbit", Section::Hawkbit),
            ("gservice", Section::General),
            ("download", Section::Download),
            ("webserver", Section::Webserver),
        ]
        .into_iter()
        .find(|(known, _)| name.is(known));
        if let Some((_, section)) = section {
            return Some(Node::Section(section));
        }
        // `processes` may come later, so the group is judged at the end.
        if self.groups.iter().all(Option::is_some) {
            return None;
        }
        self.group_name = Some(name);
        self.group_unknown = Tally::NONE;
        Some(Node::Section(Section::Process))
    }

    fn unknown_name(&mut self, section: Section, line: u32, report: &mut Report<'_>) {
        if section == Section::Process {
            self.group_unknown.add(line);
        } else {
            let kind = FindingKind::NameUnknown;
            report(Finding::new(Severity::Medium, kind, line));
        }
    }

    fn scalar(
        &mut self,
        node: Node,
        name: Option<Text<'a>>,
        value: Value<'a>,
        line: u32,
        report: &mut Report<'_>,
    ) {
        match (node, name) {
            (Node::Section(section), Some(name)) => match setting::find(name, section) {
                Some(entry) => self.setting(entry, section, value, line, report),
                None => self.unknown_name(section, line, report),
            },
            (Node::Programs | Node::Program | Node::InProgram, _) => {
                let Value::Text(text) = value else {
                    return;
                };
                if node == Node::Program && name.is_some_and(|name| name.is("name")) {
                    self.program_name = Some(text);
                } else if place_of_command(text) == Place::Temporary {
                    let kind = FindingKind::PathTemporary(Setting::Processes);
                    report(Finding::new(Severity::High, kind, line));
                }
            }
            (Node::Free, _) => {}
            // A setting outside of a section, or a value where a group belongs.
            _ => {
                let kind = FindingKind::NameUnknown;
                report(Finding::new(Severity::Medium, kind, line));
            }
        }
    }

    /// Checks a setting and keeps it, if it has an effect.
    fn setting(
        &mut self,
        entry: &Entry,
        section: Section,
        value: Value<'a>,
        line: u32,
        report: &mut Report<'_>,
    ) {
        let setting = entry.setting;
        // A secret is one, whether SWUpdate reads it or not.
        self.judge_secret(setting, section, value, line, report);
        if !entry.is_read_in(section) || self.is_for_other_server(entry, section) {
            report(without_effect(setting, line));
            return;
        }
        // SWUpdate ignores a value of the wrong type, so it is no protection.
        let held = check(entry, section, value, line, self.setup, report)
            .filter(|held| !matches!(held, Held::WrongType));
        if let (Some(Held::Text(text)), Some(longest)) = (held, self.longest(entry, section)) {
            if text.bytes().nth(longest).is_some() {
                let kind = FindingKind::ValueTooLong(setting);
                report(Finding::new(Severity::Medium, kind, line));
            }
        }
        self.settings.replace(setting, held, line);
    }

    /// `true` for a name in `suricatta` that the stated server does not read.
    fn is_for_other_server(&self, entry: &Entry, section: Section) -> bool {
        // These are read before the server gets the group.
        let is_for_every_server = matches!(
            entry.setting,
            Setting::Enable
                | Setting::Server
                | Setting::Userid
                | Setting::Groupid
                | Setting::User
                | Setting::Group
                | Setting::SelinuxContext
        );
        if section != Section::Suricatta || is_for_every_server {
            return false;
        }
        match self.setup.server() {
            UpdateServer::Unknown => false,
            UpdateServer::Hawkbit => !entry.is_read_in(Section::Hawkbit),
            // An own module may read further names itself.
            UpdateServer::Lua => entry.is_ignored_in(Section::Wfx),
        }
    }

    /// How many bytes of a text SWUpdate keeps, as far as it is known.
    fn longest(&self, entry: &Entry, section: Section) -> Option<usize> {
        match (section, entry.setting) {
            (Section::Globals, _)
            | (Section::Download, Setting::Authentication | Setting::Url)
            | (
                Section::Thingsboard,
                Setting::Targettoken | Setting::Package | Setting::Title | Setting::Version,
            ) => Some(255),
            // A module written in Lua gets the whole text.
            (Section::Suricatta, _)
                if self.setup.server() == UpdateServer::Lua
                    || !entry.is_read_in(Section::Hawkbit) =>
            {
                None
            }
            (
                Section::Suricatta
                | Section::Hawkbit
                | Section::General
                | Section::Thingsboard
                | Section::Download
                | Section::Delta
                | Section::Webserver,
                _,
            ) => Some(127),
            _ => None,
        }
    }

    fn judge_secret(
        &mut self,
        setting: Setting,
        section: Section,
        value: Value<'_>,
        line: u32,
        report: &mut Report<'_>,
    ) {
        let is_there = match value {
            Value::Text(text) => !text.is_empty() && !text.is_placeholder(),
            Value::Number(_) => true,
            _ => false,
        };
        if !is_there {
            return;
        }
        match setting {
            Setting::Gatewaytoken => {
                report(Finding::new(Severity::Medium, FindingKind::SharedToken, line));
            }
            Setting::Targettoken
            | Setting::TenantToken
            | Setting::ApiKey
            | Setting::Authentication
            | Setting::Sslkeypassword
            | Setting::Auth
            | Setting::AuthToken => {
                let kind = FindingKind::SecretInText(setting);
                report(Finding::new(Severity::Low, kind, line));
            }
            Setting::Value if section == Section::Header => self.headers.add(line),
            _ => {}
        }
    }

    /// Judges the section that ends.
    fn judge(&mut self, section: Section, report: &mut Report<'_>) {
        let line = self.section_line;
        match section {
            Section::Globals => self.judge_globals(report),
            Section::UpdateType => self.judge_update_type(report),
            Section::Process => self.end_group(report),
            Section::Webserver => {
                self.judge_web_server(report);
                let rights = self.rights(report);
                self.processes.add(rights, line);
            }
            Section::Suricatta => {
                self.judge_connection(section, report);
                self.suricatta = Some((self.settings.names(), line));
                let rights = self.rights(report);
                self.processes.add(rights, line);
            }
            Section::Download => {
                self.judge_connection(section, report);
                let rights = self.rights(report);
                self.processes.add(rights, line);
                self.download = Some(rights);
            }
            Section::Delta => {
                self.judge_connection(section, report);
                self.delta_line = line;
            }
            Section::Hawkbit | Section::Wfx | Section::General | Section::Thingsboard => {
                self.judge_connection(section, report);
                self.in_suricatta.add(line);
                match section {
                    Section::Hawkbit => self.later[0] = Some((self.settings.names(), line)),
                    Section::Wfx => self.later[1] = Some((self.settings.names(), line)),
                    _ => {}
                }
            }
            // The other sections are none of `swupdate.cfg`.
            Section::Header | Section::Top | Section::Software | Section::Part => {}
        }
    }

    /// The user and the group of a process.
    fn rights(&self, report: &mut Report<'_>) -> Rights {
        Rights {
            has_user: self.has_identity(Setting::Userid, Setting::User, report),
            has_group: self.has_identity(Setting::Groupid, Setting::Group, report),
        }
    }

    /// `true` if the number or the name is there and does not stand for root.
    fn has_identity(&self, number: Setting, name: Setting, report: &mut Report<'_>) -> bool {
        let by_number = match self.settings.get(number) {
            // With `0`, SWUpdate looks at the name.
            None | Some((Held::Number(0), _)) => None,
            Some((Held::Number(id), line)) if !(1..=MAX_ID).contains(&id) => {
                report(invalid(number, line));
                Some(false)
            }
            Some(_) => Some(true),
        };
        let Some((held, line)) = self.settings.get(name) else {
            return by_number.unwrap_or(false);
        };
        if let Some(is_set) = by_number {
            let kind = FindingKind::SettingOverridden(name);
            let finding = Finding::new(Severity::Low, kind, line);
            report(finding.related_to(self.settings.line(number)));
            return is_set;
        }
        let Held::Text(text) = held else {
            // A placeholder, which has a finding. An older version ignores the name.
            return !self.setup.may_be_older(RIGHTS_ADDED);
        };
        let kind = FindingKind::UserByName(name);
        report(Finding::new(Severity::Low, kind, line));
        let is_root = text.is("root") || digits(text, 10).is_some();
        !is_root && !self.setup.may_be_older(RIGHTS_ADDED)
    }

    /// Notes a group that may belong to a program.
    fn end_group(&mut self, report: &mut Report<'_>) {
        let Some(name) = self.group_name.take() else {
            return;
        };
        let rights = self.rights(report);
        if let Some(place) = self.groups.iter_mut().find(|place| place.is_none()) {
            *place = Some(Group {
                name,
                line: self.section_line,
                rights,
                unknown_names: self.group_unknown,
            });
        }
    }

    /// Notes an entry of `processes`. One without a name does not start.
    fn end_program(&mut self) {
        let Some(name) = self.program_name.take() else {
            return;
        };
        let line = self.program_line;
        match self.programs.iter_mut().find(|place| place.is_none()) {
            Some(place) => *place = Some((name, line)),
            // Not compared, so the worst is assumed.
            None => self.root_programs.add(line),
        }
    }

    fn judge_globals(&mut self, report: &mut Report<'_>) {
        self.has_globals = true;
        self.limit = self.lowest_version();
        // An older version would ignore it.
        self.is_type_required = self.settings.is_flag(Setting::UpdateTypeRequired, true)
            && !self.setup.may_be_older(TYPES_ADDED);
        self.judge_keys(report);
        self.judge_purpose(report);
        for setting in [Setting::AesKeyFile, Setting::DecryptionKeyFile] {
            if self.settings.has(setting) {
                let kind = FindingKind::DecryptionKey(setting);
                report(Finding::new(Severity::Info, kind, self.settings.line(setting)));
            }
        }
        self.judge_overridden(
            Setting::AesKeyFile,
            Setting::DecryptionKeyFile,
            Severity::Low,
            report,
        );
        for (setting, is_fixed) in [
            (Setting::PublicKeyFile, true),
            (Setting::CaPath, true),
            (Setting::GpgHomeDir, true),
            (Setting::CrlPath, false),
            (Setting::AesKeyFile, false),
            (Setting::DecryptionKeyFile, false),
        ] {
            self.judge_path(setting, is_fixed, Severity::High, report);
        }
        for setting in [
            Setting::FwenvConfigLocation,
            Setting::NamespaceVars,
            Setting::GenSwversions,
        ] {
            self.judge_path(setting, false, Severity::Medium, report);
        }
        self.judge_commands(&[Setting::Preupdatecmd, Setting::Postupdatecmd], report);
        if let Some((name, line)) = self.settings.text(Setting::Bootloader) {
            if name.is("none") {
                let kind = FindingKind::BootloaderNone;
                report(Finding::new(Severity::Medium, kind, line));
            } else if !name.is_one_of(&["uboot", "grub", "ebg", "cboot"]) {
                let kind = FindingKind::ValueUnknown(Setting::Bootloader);
                report(Finding::new(Severity::Medium, kind, line));
            }
        }
        if let Some((selection, line)) = self.settings.text(Setting::Select) {
            if selection.bytes().any(|byte| byte == b',') {
                report(Finding::new(Severity::Low, FindingKind::SelectionFixed, line));
            } else {
                report(invalid(Setting::Select, line));
            }
        }
        self.judge_restart(report);
        self.judge_log(report);
        self.judge_sockets(report);
    }

    /// Reports a setting that another one of the same group replaces.
    fn judge_overridden(
        &self,
        loser: Setting,
        winner: Setting,
        severity: Severity,
        report: &mut Report<'_>,
    ) {
        if self.settings.has(loser) && self.settings.has(winner) {
            let kind = FindingKind::SettingOverridden(loser);
            let finding = Finding::new(severity, kind, self.settings.line(loser));
            report(finding.related_to(self.settings.line(winner)));
        }
    }

    fn judge_restart(&self, report: &mut Report<'_>) {
        if let Some((text, line)) = self.settings.text(Setting::Reboot) {
            if text.is("disabled") {
                let kind = FindingKind::RestartOff(Setting::Reboot);
                report(Finding::new(Severity::Low, kind, line));
            } else if !text.is("enabled") {
                let kind = FindingKind::ValueUnknown(Setting::Reboot);
                report(Finding::new(Severity::Medium, kind, line));
            }
        }
    }

    /// Addresses are logged from level 4 on. `verbose` replaces the level.
    fn judge_log(&self, report: &mut Report<'_>) {
        let setting = match self.settings.get(Setting::Verbose) {
            Some((Held::Flag(true), _)) => Setting::Verbose,
            Some((Held::Number(level), _)) if level != 0 => Setting::Verbose,
            _ => match self.settings.get(Setting::Loglevel) {
                Some((Held::Number(level), _)) if level >= 4 => Setting::Loglevel,
                _ => return,
            },
        };
        let kind = FindingKind::TraceLog(setting);
        report(Finding::new(Severity::Low, kind, self.settings.line(setting)));
    }

    fn judge_sockets(&mut self, report: &mut Report<'_>) {
        let control = Finding::new(
            self.setup.severity(Severity::High, Severity::Medium),
            FindingKind::ControlSocketOpen,
            self.settings.line(Setting::CtrlSocketMode),
        );
        let progress = Finding::new(
            Severity::Low,
            FindingKind::ProgressSocketOpen,
            self.settings.line(Setting::ProgressSocketMode),
        );
        self.sockets = [
            self.socket(Setting::CtrlSocketMode, Setting::CtrlSocketGroup, control, report),
            self.socket(
                Setting::ProgressSocketMode,
                Setting::ProgressSocketGroup,
                progress,
                report,
            ),
        ];
        let setting = Setting::ProgressMaxClients;
        if let Some((Held::Number(clients), line)) = self.settings.get(setting) {
            if clients < 0 {
                report(invalid(setting, line));
            } else if clients > 0 {
                let severity = if self.sockets[1].is_some() {
                    Severity::Info
                } else {
                    Severity::Low
                };
                let kind = FindingKind::ProgressClientsLimited;
                report(Finding::new(severity, kind, line));
            }
        }
    }

    /// The socket if not everybody can use it. Else reports `open`.
    fn socket(
        &self,
        mode: Setting,
        group: Setting,
        open: Finding,
        report: &mut Report<'_>,
    ) -> Option<Socket> {
        // An older version ignores both settings, whatever they say.
        let may_be_ignored = self.setup.may_be_older(RIGHTS_ADDED);
        let mut bits = None;
        if let Some((held, line)) = self.settings.get(mode) {
            if let Held::Text(text) = held {
                bits = digits(text, 8).filter(|bits| *bits <= 0o7777);
                if bits.is_none() {
                    // SWUpdate does not start.
                    report(Finding::new(Severity::High, FindingKind::ValueInvalid(mode), line));
                }
            }
            // Else it is a placeholder, which has a finding.
            if bits.is_none() {
                if may_be_ignored {
                    report(open);
                }
                return None;
            }
        }
        match bits {
            // Whoever may write can connect.
            Some(bits) if bits & 0o002 == 0 && !may_be_ignored => {
                let has_group = match self.settings.get(group) {
                    Some((Held::Text(name), _)) => {
                        !name.is("root") && digits(name, 10) != Some(0)
                    }
                    held => held.is_some(),
                };
                Some(Socket {
                    line: self.settings.line(mode),
                    is_for_group: bits & 0o020 != 0,
                    has_group,
                })
            }
            _ => {
                report(open);
                None
            }
        }
    }

    /// The kind of signature that belongs to the library in the text.
    fn provider(&self) -> Option<Signatures> {
        let (provider, _) = self.settings.text(Setting::DigestProvider)?;
        if provider.is("GPG") {
            Some(Signatures::Gpg)
        } else if provider.is_one_of(&["opensslRSA", "mbedTLSRSA"]) {
            Some(Signatures::Rsa)
        } else if provider.is_one_of(&["opensslCMS", "pkcs#7WolfSSL"]) {
            Some(Signatures::Cms)
        } else {
            None
        }
    }

    /// What decides about signatures: the setup, or a library that the text names.
    fn signatures(&self) -> Signatures {
        let stated = self.setup.signatures();
        let is_open = matches!(stated, Signatures::Unknown | Signatures::Required);
        if is_open && !self.setup.may_be_older(TYPES_ADDED) {
            self.provider().unwrap_or(stated)
        } else {
            stated
        }
    }

    /// What the check of signatures needs.
    fn judge_keys(&self, report: &mut Report<'_>) {
        let signatures = self.signatures();
        // Both fill the same place.
        let has_key =
            self.settings.has(Setting::PublicKeyFile) || self.settings.has(Setting::CaPath);
        let is_for_gpg =
            self.settings.has(Setting::GpgHomeDir) || self.settings.has(Setting::GpgmeProtocol);
        if signatures == Signatures::NotRequired {
            let used = [Setting::PublicKeyFile, Setting::CaPath, Setting::GpgHomeDir]
                .into_iter()
                .find(|setting| self.settings.has(*setting));
            if let Some(setting) = used {
                let kind = FindingKind::KeyUnused(setting);
                report(Finding::new(Severity::Medium, kind, self.settings.line(setting)));
            }
            return;
        }
        let (needs_key, needs_gpg) = match signatures {
            Signatures::Rsa | Signatures::Cms => (true, false),
            Signatures::Gpg => (false, true),
            _ => (!is_for_gpg, is_for_gpg && !has_key),
        };
        if needs_key && !has_key {
            let kind = FindingKind::SettingMissing(Setting::PublicKeyFile);
            report(Finding::new(Severity::High, kind, 0));
        }
        if needs_gpg {
            for setting in [Setting::GpgHomeDir, Setting::GpgmeProtocol] {
                if !self.settings.has(setting) {
                    let kind = FindingKind::SettingMissing(setting);
                    report(Finding::new(Severity::High, kind, 0));
                }
            }
        }
        // Who can sign is not what the other setting says.
        self.judge_overridden(
            Setting::PublicKeyFile,
            Setting::CaPath,
            Severity::Medium,
            report,
        );
        let (may_be_cms, may_be_gpg) = match signatures {
            Signatures::Rsa => (false, false),
            Signatures::Cms => (true, false),
            Signatures::Gpg => (false, true),
            _ => (has_key || !is_for_gpg, is_for_gpg),
        };
        // Also if the library in the text contradicts what the caller stated.
        let has_no_certificates =
            |kind: Signatures| matches!(kind, Signatures::Rsa | Signatures::Gpg);
        if has_no_certificates(signatures) || self.provider().is_some_and(has_no_certificates) {
            self.judge_unused(report);
        }
        if may_be_gpg {
            self.judge_gpg(report);
        }
        if may_be_cms {
            self.judge_certificates(report);
        }
    }

    /// Settings that look like a protection, but are only for CMS.
    fn judge_unused(&self, report: &mut Report<'_>) {
        for setting in [
            Setting::CertPurpose,
            Setting::ForcedSignerName,
            Setting::CrlPath,
            Setting::CrlCheckAll,
        ] {
            if self.settings.has(setting) {
                let kind = FindingKind::SettingUnused(setting);
                let line = self.settings.line(setting);
                report(Finding::new(Severity::Medium, kind, line));
            }
        }
    }

    fn judge_gpg(&self, report: &mut Report<'_>) {
        let Some((protocol, line)) = self.settings.text(Setting::GpgmeProtocol) else {
            return;
        };
        if protocol.is("cms") {
            // GHSA-p837-xh6v-hmff names 2023.12 as the first version with the error.
            // The setting came with the same one.
            if self.setup.may_be_older(CMS_REPAIRED) {
                let kind = FindingKind::AnyCertificateAccepted;
                report(Finding::new(Severity::High, kind, line));
            }
        } else if !protocol.is("openpgp") {
            let kind = FindingKind::ValueUnknown(Setting::GpgmeProtocol);
            report(Finding::new(Severity::Medium, kind, line));
        }
    }

    /// With an unknown value SWUpdate does not start, whatever checks signatures.
    fn judge_purpose(&self, report: &mut Report<'_>) {
        if let Some((purpose, line)) = self.settings.text(Setting::CertPurpose) {
            if !purpose.is_one_of(&["emailProtection", "codeSigning"]) {
                let kind = FindingKind::ValueUnknown(Setting::CertPurpose);
                report(Finding::new(Severity::High, kind, line));
            }
        }
    }

    fn judge_certificates(&self, report: &mut Report<'_>) {
        let purpose = self.settings.text(Setting::CertPurpose);
        let is_other_purpose = purpose.is_some_and(|(purpose, _)| !purpose.is("emailProtection"));
        if self.settings.has(Setting::ForcedSignerName) {
            if self.setup.may_be_older(CMS_REPAIRED) {
                let line = self.settings.line(Setting::ForcedSignerName);
                let kind = FindingKind::SignerNameBypass;
                // One of the two errors needs no valid signature.
                report(Finding::new(Severity::High, kind, line));
            }
        } else if !is_other_purpose {
            let kind = FindingKind::SignersNotLimited;
            report(Finding::new(Severity::Low, kind, 0));
        }
        let line = self.settings.line(Setting::CrlPath);
        if line == 0 || self.setup.may_be_older(RIGHTS_ADDED) {
            let kind = FindingKind::NoRevocationCheck;
            report(Finding::new(Severity::Medium, kind, line));
        }
        if line == 0 {
            return;
        }
        let kind = FindingKind::RevocationListNeeded;
        report(Finding::new(Severity::Info, kind, line));
        if !self.settings.is_flag(Setting::CrlCheckAll, true) {
            let kind = FindingKind::RevocationPartial;
            report(Finding::new(Severity::Low, kind, line));
        }
    }

    fn lowest_version(&self) -> Limit {
        match self.settings.get(Setting::NoDowngrading) {
            None => Limit::Missing,
            Some((Held::Release { is_zero: true }, line)) => Limit::Zero(line),
            Some((Held::Release { is_zero: false }, _)) => Limit::Set,
            Some(_) => Limit::Unclear,
        }
    }

    fn judge_update_type(&mut self, report: &mut Report<'_>) {
        self.types.add(self.section_line);
        match self.lowest_version() {
            Limit::Missing => self.types_without_limit.add(self.section_line),
            Limit::Zero(line) => {
                self.types_without_limit.add(line);
                self.types_with_zero.add(line);
            }
            Limit::Set | Limit::Unclear => {}
        }
        self.judge_commands(&[Setting::Preupdatecmd, Setting::Postupdatecmd], report);
        self.judge_restart(report);
    }

    /// Sections with a connection to a server.
    fn judge_connection(&self, section: Section, report: &mut Report<'_>) {
        // A signature protects the image, but not tokens and messages.
        let severity = self.setup.severity(Severity::High, Severity::Medium);
        for setting in [Setting::Url, Setting::Logurl] {
            let Some((url, line)) = self.settings.text(setting) else {
                continue;
            };
            match protection(url) {
                Protection::Tls | Protection::Loopback => {}
                Protection::None => {
                    let kind = FindingKind::PlainHttp(setting);
                    report(Finding::new(severity, kind, line));
                }
                Protection::Unknown => {
                    let kind = FindingKind::ValueUnknown(setting);
                    report(Finding::new(Severity::Medium, kind, line));
                }
            }
        }
        // Without a stated server, either of the two may be the one that counts.
        for (setting, dangerous) in [(Setting::Nocheckcert, true), (Setting::Strictssl, false)] {
            if self.settings.is_flag(setting, dangerous) {
                let kind = FindingKind::CertificateNotChecked(setting);
                report(Finding::new(severity, kind, self.settings.line(setting)));
            }
        }
        let key = self.settings.line(Setting::Sslkey);
        let certificate = self.settings.line(Setting::Sslcert);
        if (key == 0) != (certificate == 0) {
            let kind = FindingKind::ClientCertificateIncomplete;
            report(Finding::new(Severity::Low, kind, key.max(certificate)));
        }
        self.judge_path(Setting::Cafile, true, Severity::High, report);
        for setting in [Setting::Sslkey, Setting::Sslcert, Setting::PrivateKey] {
            self.judge_path(setting, false, Severity::High, report);
        }
        self.judge_path(Setting::CachedFile, false, severity, report);
        if let Some((ciphers, line)) = self.settings.text(Setting::Ciphers) {
            let (severity, kind) = if has_weak_cipher(ciphers) {
                (Severity::Medium, FindingKind::CiphersWeak)
            } else {
                (Severity::Info, FindingKind::CiphersSet)
            };
            report(Finding::new(severity, kind, line));
        }
        self.judge_commands(&[Setting::IdentityScript, Setting::InventoryScript], report);
        self.judge_server(section, report);
    }

    /// Settings of the update servers that are not about the connection.
    fn judge_server(&self, section: Section, report: &mut Report<'_>) {
        let token = [Setting::Targettoken, Setting::Gatewaytoken]
            .into_iter()
            .find(|setting| self.settings.has(*setting));
        // In `delta` and `thingsboard`, no setting keeps the token back.
        let is_for_hawkbit = matches!(section, Section::Suricatta | Section::Hawkbit)
            && self.setup.server() != UpdateServer::Lua;
        if let Some(token) = token.filter(|_| is_for_hawkbit) {
            if !self.settings.is_flag(Setting::Usetokentodwl, false) {
                let line = self.settings.line(token);
                report(Finding::new(Severity::Info, FindingKind::TokenWithDownload, line));
            }
        }
        if let Some((result, line)) = self.settings.text(Setting::Confirm) {
            let kind = if result.is_one_of(&["ok", "failed"]) {
                FindingKind::ResultFixed(Setting::Confirm)
            } else {
                FindingKind::ValueUnknown(Setting::Confirm)
            };
            report(Finding::new(Severity::Medium, kind, line));
        }
        if let Some((Held::Number(_), line)) = self.settings.get(Setting::Pstate) {
            let kind = FindingKind::ResultFixed(Setting::Pstate);
            report(Finding::new(Severity::Medium, kind, line));
        }
        if self.settings.is_flag(Setting::DryRun, true) {
            let line = self.settings.line(Setting::DryRun);
            report(Finding::new(Severity::High, FindingKind::DryRun, line));
        }
        if self.settings.is_flag(Setting::Debug, true) {
            let kind = FindingKind::TraceLog(Setting::Debug);
            let line = self.settings.line(Setting::Debug);
            report(Finding::new(Severity::Low, kind, line));
        }
        if let Some((package, line)) = self.settings.text(Setting::Package) {
            if !package.is_one_of(&["firmware", "software"]) {
                let kind = FindingKind::ValueUnknown(Setting::Package);
                report(Finding::new(Severity::Medium, kind, line));
            }
        }
    }

    fn judge_web_server(&self, report: &mut Report<'_>) {
        self.judge_web_access(report);
        self.judge_web_tls(report);
        let origin = self.settings.text(Setting::AllowedOrigin);
        let is_any = origin.is_some_and(|(origin, _)| origin.is("*"));
        if is_any || self.setup.may_be_older(RIGHTS_ADDED) {
            let line = origin.map_or(self.section_line, |(_, line)| line);
            report(Finding::new(Severity::Medium, FindingKind::WebAnyOrigin, line));
        }
        let timeout = self.settings.get(Setting::Timeout);
        if matches!(timeout, None | Some((Held::Number(0), _))) {
            let line = timeout.map_or(self.section_line, |(_, line)| line);
            report(Finding::new(Severity::Low, FindingKind::WebNoTimeout, line));
        }
        if !self.settings.has(Setting::DocumentRoot) {
            let kind = FindingKind::WebNoRoot;
            report(Finding::new(Severity::Medium, kind, self.section_line));
        }
        if self.settings.is_flag(Setting::EnableDirectoryListing, true) {
            let line = self.settings.line(Setting::EnableDirectoryListing);
            report(Finding::new(Severity::Low, FindingKind::WebListing, line));
        }
        if self.settings.is_flag(Setting::RunPostupdate, false) {
            let kind = FindingKind::RestartOff(Setting::RunPostupdate);
            let line = self.settings.line(Setting::RunPostupdate);
            report(Finding::new(Severity::Low, kind, line));
        }
        for setting in [
            Setting::GlobalAuthFile,
            Setting::SslCertificate,
            Setting::SslCertificateKey,
        ] {
            self.judge_path(setting, false, Severity::High, report);
        }
        self.judge_path(Setting::DocumentRoot, false, Severity::Medium, report);
    }

    fn judge_web_access(&self, report: &mut Report<'_>) {
        let severity = self.setup.severity(Severity::High, Severity::Medium);
        let file = self.settings.line(Setting::GlobalAuthFile);
        let domain = self.settings.line(Setting::AuthDomain);
        if file == 0 && domain == 0 {
            let kind = FindingKind::WebNoAuthentication;
            report(Finding::new(severity, kind, self.section_line));
        } else if file == 0 || domain == 0 {
            // Everybody gets in before this version, and nobody since then.
            let severity = if self.setup.may_be_older(RIGHTS_ADDED) {
                severity
            } else {
                Severity::Medium
            };
            let kind = FindingKind::WebAuthenticationIncomplete;
            report(Finding::new(severity, kind, file.max(domain)));
        }
        let first = [
            Setting::GlobalAuthFile,
            Setting::AuthDomain,
            Setting::AllowedOrigin,
        ]
        .into_iter()
        .map(|setting| self.settings.line(setting))
        .filter(|line| *line != 0)
        .min();
        // Older versions have only the web server that reads them.
        if let Some(line) = first.filter(|_| !self.setup.is_older(RIGHTS_ADDED)) {
            report(Finding::new(Severity::Low, FindingKind::WebServerUnknown, line));
        }
    }

    /// Only an option of the command line turns TLS on.
    fn judge_web_tls(&self, report: &mut Report<'_>) {
        let certificate = self.settings.line(Setting::SslCertificate);
        let key = self.settings.line(Setting::SslCertificateKey);
        let line = match certificate.max(key) {
            0 => self.section_line,
            line => line,
        };
        if !self.setup.has_web_tls() {
            let severity = self.setup.severity(Severity::Medium, Severity::Low);
            report(Finding::new(severity, FindingKind::WebNoTls, line));
        } else if certificate == 0 || key == 0 {
            report(Finding::new(Severity::Low, FindingKind::WebTlsIncomplete, line));
        }
    }

    /// `is_fixed`: the file belongs to the installed system.
    fn judge_path(
        &self,
        setting: Setting,
        is_fixed: bool,
        severity: Severity,
        report: &mut Report<'_>,
    ) {
        if let Some((path, line)) = self.settings.text(setting) {
            report_place(place(path), setting, is_fixed, severity, line, report);
        }
    }

    fn judge_commands(&self, settings: &[Setting], report: &mut Report<'_>) {
        for setting in settings {
            if let Some((command, line)) = self.settings.text(*setting) {
                let kind = FindingKind::Command(*setting);
                report(Finding::new(Severity::Info, kind, line));
                let place = place_of_command(command);
                report_place(place, *setting, true, Severity::High, line, report);
            }
        }
    }

    /// Findings that need the whole text.
    fn finish(&mut self, report: &mut Report<'_>) {
        self.judge_programs(report);
        if !self.has_globals {
            report(Finding::new(Severity::High, FindingKind::GlobalsMissing, 0));
            self.settings = Settings::EMPTY;
            self.judge_globals(report);
        }
        let is_covered_by_types =
            self.is_type_required && self.types.count > 0 && self.types_without_limit.count == 0;
        let kind = FindingKind::OlderImages;
        match self.limit {
            Limit::Set | Limit::Unclear => {
                self.types_with_zero.report(Severity::Medium, kind, report);
            }
            Limit::Missing | Limit::Zero(_) if is_covered_by_types => {}
            Limit::Missing => report(Finding::new(Severity::Medium, kind, 0)),
            Limit::Zero(line) => report(Finding::new(Severity::Medium, kind, line)),
        }
        if self.types.count > 0 && !self.is_type_required {
            let kind = FindingKind::UpdateTypeOptional;
            report(Finding::new(Severity::Low, kind, self.types.line));
        }
        self.judge_later_groups(report);
        self.headers.report(Severity::Low, FindingKind::HttpHeaders, report);
        self.judge_processes(report);
        let kind = FindingKind::Placeholder;
        self.placeholders.report(Severity::Medium, kind, report);
    }

    /// Finds the group of each program.
    fn judge_programs(&mut self, report: &mut Report<'_>) {
        for group in self.groups.iter().flatten() {
            let is_program = self
                .programs
                .iter()
                .flatten()
                .any(|(name, _)| name.is_same_as(group.name));
            if is_program {
                let kind = FindingKind::NameUnknown;
                group.unknown_names.report(Severity::Medium, kind, report);
            } else {
                section_unknown(group.line, report);
            }
        }
        for (name, line) in self.programs.iter().flatten() {
            let group = self
                .groups
                .iter()
                .flatten()
                .find(|group| group.name.is_same_as(*name));
            match group.map_or(Rights::OF_SWUPDATE, |group| group.rights) {
                Rights { has_user: false, .. } => self.root_programs.add(*line),
                Rights { has_group: false, .. } => self.processes.root_group.add(*line),
                _ => {}
            }
        }
    }

    /// Settings of `suricatta` that a later group repeats. Each group is judged by
    /// itself.
    fn judge_later_groups(&self, report: &mut Report<'_>) {
        let Some((names, first)) = self.suricatta else {
            return;
        };
        for (later, line) in self.later.into_iter().flatten() {
            let count = names.shared(later);
            if count > 0 {
                let finding = Finding::new(Severity::Low, FindingKind::GroupsOverlap, line);
                report(finding.related_to(first).counted(count));
            }
        }
    }

    fn judge_processes(&mut self, report: &mut Report<'_>) {
        if self.delta_line != 0 {
            // The process that loads the parts has the rights of `download`.
            let rights = self.download.unwrap_or(Rights::OF_SWUPDATE);
            self.processes.add(rights, self.delta_line);
        }
        if self.suricatta.is_none() {
            // Nothing sets a user for the process of these groups.
            self.processes.root.merge(self.in_suricatta);
        }
        let kind = FindingKind::RunsAsRoot;
        self.processes.root.report(Severity::Medium, kind, report);
        let kind = FindingKind::ProcessesAsRoot;
        self.root_programs.report(Severity::Low, kind, report);
        let kind = FindingKind::RootGroup;
        self.processes.root_group.report(Severity::Low, kind, report);
        let names = [
            (Setting::CtrlSocketMode, Setting::CtrlSocketGroup),
            (Setting::ProgressSocketMode, Setting::ProgressSocketGroup),
        ];
        let with_user = self.processes.own_user.count;
        let with_group = self.processes.own_group.count;
        for (socket, (mode, group)) in self.sockets.into_iter().zip(names) {
            let Some(socket) = socket else {
                continue;
            };
            // One side has a group of its own, the other one that of SWUpdate.
            let is_apart = if socket.has_group {
                with_user > with_group
            } else {
                with_group > 0
            };
            let setting = if !socket.is_for_group && with_user > 0 {
                mode
            } else if is_apart {
                group
            } else {
                continue;
            };
            let kind = FindingKind::SocketNotReachable(setting);
            report(Finding::new(Severity::Medium, kind, socket.line));
        }
    }
}

fn section_unknown(line: u32, report: &mut Report<'_>) {
    let kind = FindingKind::SectionUnknown;
    report(Finding::new(Severity::Medium, kind, line));
}

fn report_place(
    place: Place,
    setting: Setting,
    is_fixed: bool,
    severity: Severity,
    line: u32,
    report: &mut Report<'_>,
) {
    let (severity, kind) = match place {
        Place::Temporary => (severity, FindingKind::PathTemporary(setting)),
        Place::Unclear => (Severity::Low, FindingKind::PathUnclear(setting)),
        Place::Other if is_fixed => (Severity::Low, FindingKind::PathUnusual(setting)),
        Place::Relative | Place::System | Place::Other => return,
    };
    report(Finding::new(severity, kind, line));
}

/// Looks for names of weak ciphers in a list for OpenSSL. Entries that start with
/// `!` or `-` remove ciphers.
fn has_weak_cipher(list: Text<'_>) -> bool {
    const WEAK: [&[u8]; 9] = [
        b"NULL", b"EXP", b"RC4", b"DES", b"MD5", b"ADH", b"AECDH", b"LOW", b"SECLEVEL=0",
    ];
    // The end of what was read, long enough for the longest name.
    let mut last = [0u8; 10];
    let mut is_start = true;
    let mut is_removed = false;
    for byte in list.bytes() {
        if matches!(byte, b':' | b',' | b';' | b' ') {
            last = [0; 10];
            is_start = true;
            continue;
        }
        if is_start {
            is_removed = matches!(byte, b'!' | b'-');
            is_start = false;
        }
        last.rotate_left(1);
        if let Some(end) = last.last_mut() {
            *end = byte.to_ascii_uppercase();
        }
        if !is_removed && WEAK.iter().any(|name| last.ends_with(name)) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_ciphers() {
        for (list, expected) in [
            ("ECDHE-RSA-AES256-GCM-SHA384", false),
            ("ECDHE+AESGCM:!aNULL:!MD5:-RC4", false),
            ("HIGH:!aNULL:RC4-SHA", true),
            ("DES-CBC3-SHA", true),
            ("AES128-SHA,rc4-md5", true),
            ("eNULL", true),
            ("DEFAULT@SECLEVEL=0", true),
            ("DEFAULT@SECLEVEL=2", false),
            ("!RC4 NULL-SHA256", true),
            ("!MD5;RC4-SHA", true),
            ("R:C4", false),
            ("", false),
        ] {
            let text = Text::new(list.as_bytes(), text::Style::Bare);
            assert_eq!(has_weak_cipher(text), expected, "{list}");
        }
    }
}
