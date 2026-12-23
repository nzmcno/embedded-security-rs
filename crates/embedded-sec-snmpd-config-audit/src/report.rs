//! Judges line by line and follows the access lines to each other.

use crate::finding::{Finding, FindingKind, Severity};
use crate::keyword::{self, Family, LibraryRole, Role, Vacm};
use crate::server::{
    boolean, endpoint, is_none, is_override, is_writable_by_all, master, Endpoint, Listen,
};
use crate::text::{is_misleading, Content, Fields, Lines, Section, Setting, Word, Words};
use crate::users::{create_user, session, stored_user, Keys, Strength, Version};
use crate::vacm::{
    entries, parse, Community, Entry, Extent, Grant, Level, Member, Model, Source, ViewRef,
};
use crate::Input;

/// Bytes that all walks over the text may read together.
const WORK: usize = 8_000_000;
/// snmpd cuts words at different lengths. Longer lines are not judged completely.
const LINE_LEN: usize = 1024;
/// The port of SNMP.
const PORT: u16 = 161;
/// Community names that everybody knows. See the specification for the source.
const PUBLISHED: [&str; 2] = ["public", "private"];

/// Runs the audit.
pub(crate) fn run(text: &[u8], input: Input, sink: &mut dyn FnMut(Finding)) {
    if text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF") {
        sink(Finding::new(Severity::High, FindingKind::Utf16, None));
        return;
    }
    let mut audit = Audit {
        text,
        input,
        sink,
        work: WORK,
        line: 1,
        is_limited: false,
        is_incomplete: false,
        opens_access: false,
        has_made_name: false,
        extent_of_none: None,
        trap_community: None,
        excluded: None,
        addresses: Addresses::default(),
    };
    if text.starts_with(b"\xEF\xBB\xBF") {
        audit.emit(Severity::Medium, FindingKind::ByteOrderMark);
    }
    for line in Lines::new(text) {
        audit.line = line.number;
        if line.raw.contains(&0) {
            audit.is_incomplete = true;
            audit.emit(Severity::High, FindingKind::NulByte);
        } else if is_misleading(line.raw) {
            audit.emit(Severity::Medium, FindingKind::MisleadingCharacter);
        }
        match line.content {
            Content::Blank => {}
            Content::Refused => audit.refused(),
            Content::Setting(setting) => audit.setting(&setting, line.raw.len() > LINE_LEN),
        }
    }
    audit.finish();
}

/// The `agentaddress` lines, which snmpd joins to one list.
#[derive(Default)]
struct Addresses {
    has_line: bool,
    /// `none` was read. Nothing after it counts.
    has_ended: bool,
    /// The last line ends with a comma.
    has_open_comma: bool,
}

/// What a community can reach, with the line that opens it.
#[derive(Default)]
struct Opened {
    read: Option<(Extent, u32)>,
    write: Option<(Extent, u32)>,
    has_grant: bool,
}

impl Opened {
    fn add(&mut self, read: Extent, write: Extent, line: u32) {
        self.has_grant = true;
        for (best, extent) in [(&mut self.read, read), (&mut self.write, write)] {
            let known = best.map_or(Extent::Nothing, |(extent, _)| extent);
            if extent > known {
                *best = Some((extent, line));
            }
        }
    }
}

/// Keeps the lowest level that is enough.
fn lower(best: &mut Option<(Level, u32)>, level: Level, line: u32) {
    match *best {
        Some((known, _)) if known <= level => {}
        _ => *best = Some((level, line)),
    }
}

struct Audit<'a, 's> {
    text: &'a [u8],
    input: Input,
    sink: &'s mut dyn FnMut(Finding),
    work: usize,
    /// The line that is judged.
    line: u32,
    /// The work limit was reached.
    is_limited: bool,
    /// Some part of the text was not evaluated.
    is_incomplete: bool,
    opens_access: bool,
    /// The judged line uses a name that snmpd makes itself. What completes it may not
    /// be visible.
    has_made_name: bool,
    /// What the view `none` opens. Every line for reading only refers to it.
    extent_of_none: Option<Extent>,
    trap_community: Option<Word<'a>>,
    /// The first `excluded` line and how many there are.
    excluded: Option<(u32, u32)>,
    addresses: Addresses,
}

impl<'a> Audit<'a, '_> {
    fn emit(&mut self, severity: Severity, kind: FindingKind) {
        (self.sink)(Finding::new(severity, kind, Some(self.line)));
    }

    /// A finding that another line has part in.
    fn emit_with(&mut self, severity: Severity, kind: FindingKind, related: u32) {
        let mut finding = Finding::new(severity, kind, Some(self.line));
        finding.related = Some(related).filter(|line| *line != self.line);
        (self.sink)(finding);
    }

    fn emit_counted(&mut self, severity: Severity, kind: FindingKind, count: u32) {
        if count > 0 {
            let mut finding = Finding::new(severity, kind, Some(self.line));
            finding.count = count;
            (self.sink)(finding);
        }
    }

    fn refused(&mut self) {
        self.emit(Severity::Medium, FindingKind::LineRefused);
    }

    fn not_judged(&mut self) {
        self.is_incomplete = true;
        self.emit(Severity::Medium, FindingKind::NotJudged);
    }

    /// Says that another line is missing, unless it may exist unseen.
    fn missing(&mut self, severity: Severity, kind: FindingKind) {
        if !(self.is_limited || self.has_made_name) {
            self.emit(severity, kind);
        }
    }

    /// A passphrase or key belongs in the file of the agent, not in the
    /// configuration.
    fn secret(&mut self) {
        let severity = match self.input {
            Input::Config => Severity::Medium,
            Input::Persistent => Severity::Info,
        };
        self.emit(severity, FindingKind::SecretInFile);
    }

    /// All access lines. Empty if the work limit is reached.
    fn walk(&mut self) -> impl Iterator<Item = (u32, Entry<'a>)> + 'a {
        let cost = self.text.len().saturating_add(1);
        let text: &'a [u8] = match self.work.checked_sub(cost) {
            Some(left) => {
                self.work = left;
                self.text
            }
            None => {
                self.is_limited = true;
                &[]
            }
        };
        entries(text)
    }

    fn setting(&mut self, setting: &Setting<'a>, is_long: bool) {
        let keyword = &setting.keyword;
        // snmpd looks for the small letter first.
        if !setting.has_own_section && keyword.starts_with("i") {
            if ["includedir", "includefile", "includesearch"]
                .iter()
                .any(|name| keyword.is_ignoring_case(name))
            {
                self.is_incomplete = true;
                self.emit(Severity::High, FindingKind::Include);
                return;
            }
            if keyword.is_ignoring_case("include") {
                self.refused();
                return;
            }
        }
        let agent = keyword::agent(keyword);
        let library = keyword::library(keyword);
        let is_known = match setting.section {
            Section::Agent => agent.is_some(),
            Section::Library => library.is_some(),
        };
        if !is_known {
            let kind = if agent.is_some() || library.is_some() {
                FindingKind::WrongSection
            } else {
                FindingKind::KeywordUnknown
            };
            self.emit(Severity::Medium, kind);
        } else if setting.rest.is_empty() {
            self.refused();
        } else if setting.section == Section::Agent {
            self.agent_setting(agent.unwrap_or(Role::Ignored), setting.rest, is_long);
        } else {
            self.library_setting(library.unwrap_or(LibraryRole::Ignored), setting.rest);
        }
    }

    fn library_setting(&mut self, role: LibraryRole, rest: &[u8]) {
        match (role, boolean(rest)) {
            (LibraryRole::Ignored, _)
            | (LibraryRole::DisableOld | LibraryRole::DisableV3, Some(false)) => {}
            (LibraryRole::Secret, _) => self.secret(),
            (LibraryRole::DisableOld, Some(true)) => {
                self.emit(Severity::Info, FindingKind::VersionDisabled);
            }
            (LibraryRole::DisableV3, Some(true)) => {
                self.emit(Severity::Medium, FindingKind::Version3Disabled);
            }
            (_, None) => self.refused(),
        }
    }

    fn agent_setting(&mut self, role: Role, rest: &'a [u8], is_long: bool) {
        if role == Role::Ignored {
            return;
        }
        if is_long {
            self.not_judged();
        }
        let has_quotes = match role {
            Role::Vacm(keyword) => !matches!(keyword, Vacm::View | Vacm::Access | Vacm::SetAccess),
            Role::CreateUser
            | Role::StoredUser
            | Role::TrapCommunity
            | Role::TrapSession
            | Role::Proxy => true,
            _ => false,
        };
        if has_quotes && Words::new(rest).any(|word| word.is_open) {
            self.emit(Severity::Medium, FindingKind::QuoteOpen);
        }
        match role {
            Role::Ignored => {}
            Role::Vacm(keyword) => match parse(keyword, rest) {
                Some(entry) => self.access_line(&entry),
                None => self.refused(),
            },
            Role::CreateUser => match create_user(rest) {
                Some(keys) => self.keys(keys),
                None => self.refused(),
            },
            Role::StoredUser => match stored_user(rest) {
                Some(keys) => self.keys(keys),
                None => self.not_judged(),
            },
            Role::Secret => self.secret(),
            Role::StoredAccess => {
                self.is_incomplete = true;
                self.emit(Severity::High, FindingKind::StoredAccess);
            }
            Role::AgentAddress => self.agent_address(rest),
            Role::Master => match master(rest) {
                Some(true) => self.emit(Severity::Low, FindingKind::AgentxMaster),
                Some(false) => {}
                None => self.refused(),
            },
            Role::AgentxSocket => self.agentx_socket(rest),
            Role::AgentxPerms => {
                if is_writable_by_all(rest) {
                    self.emit(Severity::Medium, FindingKind::AgentxOpenSocket);
                }
            }
            Role::Smux => self.emit(Severity::Medium, FindingKind::Smux),
            Role::Command => self.emit(Severity::Medium, FindingKind::Command),
            Role::CommandOnWrite => self.emit(Severity::Medium, FindingKind::CommandOnWrite),
            Role::Pass => self.emit(Severity::Medium, FindingKind::PassCommand),
            Role::Code => self.emit(Severity::Medium, FindingKind::CodeInAgent),
            Role::InternalWrite => self.emit(Severity::Medium, FindingKind::InternalWrite),
            Role::Override => {
                if is_override(rest) {
                    self.emit(Severity::Low, FindingKind::Override);
                } else {
                    self.refused();
                }
            }
            Role::Quit => match boolean(rest) {
                Some(true) => self.emit(Severity::Medium, FindingKind::Quit),
                Some(false) => {}
                None => self.refused(),
            },
            Role::TrapSink => self.trap_sink(rest),
            Role::TrapCommunity => self.trap_community = Words::new(rest).next(),
            Role::TrapSession => self.trap_session(rest),
            Role::Proxy => {
                self.emit(Severity::Medium, FindingKind::Proxy);
                let session = session(rest);
                if session.has_setting {
                    self.not_judged();
                }
                if session.has_secret {
                    self.secret();
                }
            }
            Role::Unjudged => self.not_judged(),
        }
    }

    fn access_line(&mut self, entry: &Entry<'a>) {
        self.has_made_name = entry.has_made_name;
        if entry.is_unclear {
            self.not_judged();
        }
        if let Some(community) = entry.community {
            self.community(&community, entry.grant);
        }
        if let Some(member) = entry.member {
            self.member(&member);
        } else if let Some(grant) = entry.grant.filter(|_| entry.community.is_none()) {
            let line = self.line;
            let grant = self.widened(grant, line);
            let mut entries = self.walk().filter_map(|(_, entry)| entry.member);
            let has_member = entries.any(|member| {
                member.group.same_as(grant.group) && member.model.fits(grant.model)
            });
            if !has_member {
                self.missing(Severity::Medium, FindingKind::Unconnected);
            }
        }
        if let Some(grant) = entry.grant {
            self.named_views(&grant);
        }
        if let Some(view) = entry.view {
            if !view.is_included {
                let (first, count) = self.excluded.unwrap_or((self.line, 0));
                self.excluded = Some((first, count.saturating_add(1)));
            } else if view.has_wildcard {
                self.emit(Severity::Low, FindingKind::ViewMask);
            }
        }
    }

    /// `setaccess` and relatives write their view into an earlier entry of the group if
    /// one admits the same messages. Then its lower level and wider model count. Of
    /// several entries snmpd takes one, here the widest values are taken.
    fn widened(&mut self, mut grant: Grant<'a>, line: u32) -> Grant<'a> {
        if !grant.changes_earlier {
            return grant;
        }
        let (model, level) = (grant.model, grant.level);
        for earlier in self
            .walk()
            .take_while(|(number, _)| *number < line)
            .filter_map(|(_, entry)| entry.grant)
        {
            let is_changed = (earlier.model == Model::Any || earlier.model == model)
                && earlier.level <= level
                && earlier.group.same_as(grant.group);
            if is_changed {
                grant.level = grant.level.min(earlier.level);
                if earlier.model == Model::Any {
                    grant.model = Model::Any;
                }
            }
        }
        grant
    }

    /// Reports a view without a line.
    fn named_views(&mut self, grant: &Grant<'a>) {
        for view in [grant.read, grant.write].into_iter().flatten() {
            let ViewRef::Named(name) = view else {
                continue;
            };
            // The last three are the usual ways to write that there is no view.
            let is_usual = ["_all_", "_none_", "none", "\"\"", "''", ""]
                .iter()
                .any(|known| name.is(known));
            let is_defined = is_usual
                || self
                    .walk()
                    .filter_map(|(_, entry)| entry.view)
                    .any(|view| view.name.same_as(&name));
            if !is_defined {
                self.missing(Severity::Low, FindingKind::ViewUndefined);
                return;
            }
        }
    }

    /// The largest part that a view opens. Exclusions are not subtracted.
    fn extent(&mut self, view: Option<ViewRef<'a>>) -> Extent {
        let (name, is_made) = match view {
            None => return Extent::Nothing,
            Some(ViewRef::Own(extent)) => return extent,
            Some(view @ ViewRef::Named(name)) => (name, view.is_made()),
        };
        if name.is("_all_") {
            return Extent::Whole;
        }
        let is_none = name.is("none");
        if let Some(extent) = self.extent_of_none.filter(|_| is_none) {
            return extent;
        }
        let extent = self
            .walk()
            .filter_map(|(_, entry)| entry.view)
            .filter(|view| view.is_included && view.name.same_as(&name))
            .map(|view| view.extent)
            .max()
            .unwrap_or(Extent::Nothing);
        if is_none {
            self.extent_of_none = Some(extent);
        }
        // The view of a short line covers something, but how much is not followed.
        if is_made {
            extent.max(Extent::Part)
        } else {
            extent
        }
    }

    fn community(&mut self, community: &Community<'a>, own: Option<Grant<'a>>) {
        if matches!(community.source, Source::Refused | Source::OtherFamily) {
            self.refused();
            return;
        }
        self.repeated(community);
        match community.source {
            Source::Denied => {
                self.emit(Severity::Info, FindingKind::SourceDenied);
                return;
            }
            Source::Nobody => {
                self.emit(Severity::Low, FindingKind::SourceNobody);
                return;
            }
            _ => {}
        }

        let mut opened = Opened::default();
        if let Some(name) = community.security_name {
            self.follow(&name, &mut opened);
        } else if let Some(grant) = own {
            let (read, write) = (self.extent(grant.read), self.extent(grant.write));
            opened.add(read, write, self.line);
        }
        if !opened.has_grant {
            self.missing(Severity::Low, FindingKind::Unconnected);
        }
        let is_local = community.source == Source::Local;
        let weaker = |local, other| if is_local { local } else { other };
        if let Some((_, line)) = opened.write {
            let severity = weaker(Severity::Medium, Severity::High);
            self.emit_with(severity, FindingKind::CommunityWrite, line);
        } else if let Some((_, line)) = opened.read {
            let severity = weaker(Severity::Low, Severity::Medium);
            self.emit_with(severity, FindingKind::CommunityRead, line);
        } else {
            return;
        }
        self.opens_access = true;

        if PUBLISHED.iter().any(|name| community.word.is(name)) {
            let severity = match community.source {
                Source::Local => Severity::Low,
                Source::Network => Severity::Medium,
                _ => Severity::High,
            };
            self.emit(severity, FindingKind::CommunityPublished);
        }
        match community.source {
            Source::Everyone => self.emit(Severity::Medium, FindingKind::SourceEveryone),
            Source::HostName => self.emit(Severity::Medium, FindingKind::SourceHostName),
            _ => {}
        }
        let whole = [opened.write, opened.read]
            .into_iter()
            .flatten()
            .find(|(extent, _)| *extent == Extent::Whole);
        if let Some((_, line)) = whole {
            let severity = weaker(Severity::Info, Severity::Low);
            self.emit_with(severity, FindingKind::WholeTree, line);
        }
    }

    /// Looks for an earlier line with the same community.
    fn repeated(&mut self, community: &Community<'a>) {
        let line = self.line;
        let earlier = self
            .walk()
            .take_while(|(number, _)| *number < line)
            .find(|(_, entry)| {
                entry.community.is_some_and(|other| {
                    let is_same_list = other.family == community.family
                        || other.family == Family::All
                        || community.family == Family::All;
                    is_same_list && other.word.same_as(&community.word)
                })
            });
        if let Some((earlier, _)) = earlier {
            self.emit_with(Severity::Low, FindingKind::CommunityRepeated, earlier);
        }
    }

    /// Follows a security name of a community to its groups and their access.
    fn follow(&mut self, name: &Word<'a>, opened: &mut Opened) {
        for (_, entry) in self.walk() {
            let Some(member) = entry.member else {
                continue;
            };
            if !member.model.is_for_communities() || !member.name.same_as(name) {
                continue;
            }
            // Such a group has the access of a community line.
            opened.has_grant |= member.group.is_made();
            for (line, entry) in self.walk() {
                let Some(grant) =
                    entry.grant.filter(|grant| grant.group.same_as(member.group))
                else {
                    continue;
                };
                let grant = self.widened(grant, line);
                let is_open = grant.level == Level::NoAuth
                    && grant.model.is_for_communities()
                    && grant.model.fits(member.model);
                if is_open {
                    let (read, write) = (self.extent(grant.read), self.extent(grant.write));
                    opened.add(read, write, line);
                }
            }
        }
    }

    /// Judges a name in a group, also the one of `rouser` and relatives.
    fn member(&mut self, member: &Member<'a>) {
        let has_community = member.model.is_for_communities()
            && self
                .walk()
                .filter_map(|(_, entry)| entry.community?.security_name)
                .any(|name| name.same_as(&member.name));
        if !member.model.is_for_users() {
            // With a community, it is judged at the line of that one.
            if !has_community {
                self.missing(Severity::Low, FindingKind::Unconnected);
            }
            return;
        }

        // The model `any` admits a user of the same name as well.
        let mut read = None;
        let mut write = None;
        let mut whole = None;
        let mut has_grant = has_community;
        let mut has_other_model = member.model == Model::Other;
        for (line, entry) in self.walk() {
            let Some(grant) = entry.grant.filter(|grant| grant.group.same_as(member.group))
            else {
                continue;
            };
            let grant = self.widened(grant, line);
            if !(grant.model.is_for_users() && grant.model.fits(member.model)) {
                continue;
            }
            has_grant = true;
            has_other_model |= grant.model == Model::Other;
            let extents = [self.extent(grant.read), self.extent(grant.write)];
            for (best, extent) in [&mut read, &mut write].into_iter().zip(extents) {
                if extent > Extent::Nothing {
                    lower(best, grant.level, line);
                }
                if extent == Extent::Whole {
                    whole.get_or_insert(line);
                }
            }
        }
        if !has_grant {
            self.missing(Severity::Low, FindingKind::Unconnected);
        }
        self.user_access(read, write);
        if read.or(write).is_none() {
            return;
        }
        if has_other_model {
            self.emit(Severity::Medium, FindingKind::OtherModel);
        }
        if let Some(line) = whole {
            self.emit_with(Severity::Low, FindingKind::WholeTree, line);
        }
    }

    /// Reports the lowest levels that are enough to read and write.
    fn user_access(&mut self, read: Option<(Level, u32)>, write: Option<(Level, u32)>) {
        match (write, read) {
            (None, None) => return,
            (Some((Level::NoAuth, line)), _) => {
                self.emit_with(Severity::High, FindingKind::UserWriteNoAuth, line);
            }
            (Some((_, line)), _) => self.emit_with(Severity::Low, FindingKind::UserWrite, line),
            (None, Some((Level::NoAuth, _))) => {}
            (None, Some((_, line))) => {
                self.emit_with(Severity::Info, FindingKind::UserRead, line);
            }
        }
        self.opens_access = true;
        let can_write_freely = matches!(write, Some((Level::NoAuth, _)));
        match read {
            Some((Level::NoAuth, line)) if !can_write_freely => {
                self.emit_with(Severity::High, FindingKind::UserReadNoAuth, line);
            }
            _ => {}
        }
        // Without authentication there is no encryption either, which is said above.
        let without_privacy = [write, read]
            .into_iter()
            .flatten()
            .find(|(level, _)| *level == Level::Auth);
        if let Some((_, line)) = without_privacy {
            self.emit_with(Severity::Low, FindingKind::UserNoPrivacy, line);
        }
    }

    fn keys(&mut self, keys: Keys) {
        if keys.authentication != Strength::None || keys.privacy != Strength::None {
            self.secret();
        }
        if keys.authentication == Strength::None {
            self.emit(Severity::Low, FindingKind::CreatedNoAuth);
        } else if keys.privacy == Strength::None {
            self.emit(Severity::Low, FindingKind::CreatedNoPrivacy);
        }
        if keys.authentication == Strength::Weak {
            self.emit(Severity::Medium, FindingKind::WeakAuthentication);
        }
        if keys.privacy == Strength::Weak {
            self.emit(Severity::Medium, FindingKind::WeakPrivacy);
        }
        if keys.is_shared && keys.privacy != Strength::None {
            self.emit(Severity::Low, FindingKind::PassphraseShared);
        }
    }

    fn agent_address(&mut self, rest: &[u8]) {
        self.addresses.has_line = true;
        if self.addresses.has_ended {
            return;
        }
        let mut everywhere = 0_u32;
        let mut tcp = 0_u32;
        let mut default_port = 0_u32;
        let mut unclear = 0_u32;
        let mut count = |endpoint: Endpoint| {
            let is_ip = !matches!(endpoint.listen, Listen::Socket | Listen::Unclear);
            let is_default = is_ip && endpoint.port.unwrap_or(PORT) == PORT;
            for (count, is_so) in [
                (&mut everywhere, endpoint.listen == Listen::Everywhere),
                (&mut tcp, endpoint.is_tcp),
                (&mut default_port, is_default),
                (&mut unclear, endpoint.listen == Listen::Unclear),
            ] {
                *count = count.saturating_add(u32::from(is_so));
            }
        };
        // Joined with this line, a comma at the end of the last one is followed by an
        // empty entry.
        if self.addresses.has_open_comma {
            count(endpoint(b""));
        }
        self.addresses.has_open_comma = rest.ends_with(b",");
        let list = rest.strip_suffix(b",").unwrap_or(rest);
        for entry in list.split(|byte| *byte == b',') {
            if is_none(entry) {
                self.addresses.has_ended = true;
                break;
            }
            count(endpoint(entry));
        }
        self.emit_counted(Severity::Low, FindingKind::ListensEverywhere, everywhere);
        self.emit_counted(Severity::Low, FindingKind::ListensTcp, tcp);
        self.emit_counted(Severity::Info, FindingKind::DefaultPort, default_port);
        self.emit_counted(Severity::Medium, FindingKind::ListenUnclear, unclear);
    }

    fn agentx_socket(&mut self, rest: &[u8]) {
        let severity = rest
            .split(|byte| *byte == b',')
            .filter_map(|entry| match endpoint(entry).listen {
                Listen::Socket => None,
                Listen::Loopback => Some(Severity::Medium),
                Listen::Address | Listen::Everywhere | Listen::Unclear => Some(Severity::High),
            })
            .max();
        if let Some(severity) = severity {
            self.emit(severity, FindingKind::AgentxNetwork);
        }
    }

    fn trap_sink(&mut self, rest: &'a [u8]) {
        let mut fields = Fields { rest };
        let mut host = fields.next();
        while let Some(option) = host.filter(|word| word.starts_with("-")) {
            if ["-name", "-tag", "-profile", "-s"].iter().any(|name| option.is(name)) {
                fields.next();
            }
            host = fields.next();
        }
        if host.is_none() {
            self.refused();
            return;
        }
        self.emit(Severity::Low, FindingKind::TrapClearText);
        let community = fields
            .next()
            .or(self.trap_community)
            .or_else(|| Words::new(b"public").next());
        if let Some(community) = community {
            self.shared_community(&community);
        }
    }

    fn trap_session(&mut self, rest: &'a [u8]) {
        let session = session(rest);
        let mut is_unclear = session.has_setting;
        match session.version {
            Version::Old => {
                self.emit(Severity::Low, FindingKind::TrapClearText);
                if let Some(community) = session.community {
                    self.shared_community(&community);
                }
            }
            Version::V3 => match session.level {
                Some(Level::Priv) => {}
                Some(_) => self.emit(Severity::Low, FindingKind::TrapNoPrivacy),
                None => is_unclear = true,
            },
            Version::Unclear => is_unclear = true,
        }
        if is_unclear {
            self.not_judged();
        }
        if session.has_secret {
            self.secret();
        }
    }

    /// Reports a community of notifications that also gives access.
    fn shared_community(&mut self, word: &Word<'a>) {
        let access = self.walk().find(|(_, entry)| {
            entry.community.is_some_and(|community| {
                community.source > Source::Nobody && community.word.same_as(word)
            })
        });
        if let Some((line, _)) = access {
            self.emit_with(Severity::Medium, FindingKind::TrapSharesCommunity, line);
        }
    }

    fn finish(mut self) {
        if let Some((first, count)) = self.excluded {
            self.line = first;
            self.emit_counted(Severity::Info, FindingKind::ViewExcludes, count);
        }
        let mut whole_text = |severity, kind| (self.sink)(Finding::new(severity, kind, None));
        if self.is_limited {
            whole_text(Severity::High, FindingKind::WorkLimit);
        }
        if self.input == Input::Config {
            if !self.addresses.has_line {
                whole_text(Severity::Low, FindingKind::ListensByDefault);
            }
            if !(self.opens_access || self.is_limited || self.is_incomplete) {
                whole_text(Severity::Info, FindingKind::NoAccess);
            }
        }
    }
}
