//! The two passes over the text.
//!
//! The first pass collects the values that apply to every connection. The second
//! one judges line by line and computes each `Match` block against them.

use crate::access::{judge, Fact};
use crate::algorithm::{family, worst_default, Rating};
use crate::finding::{Finding, FindingKind, Scope, Severity};
use crate::keyword::{lookup, Entry, Keyword, Place, Role, ALL, COUNT};
use crate::settings::{Context, Layer, Setting, View, STEADY};
use crate::text::{is_misleading, lines, split_line, Line, Parts, Short, Token, Tokens};
use crate::value::{listen, looseness, read, Log, Problem, Value};
use crate::{algorithm, Input};

/// The algorithm lists of every server.
const LISTS: [Keyword; 5] = [
    Keyword::Ciphers,
    Keyword::Macs,
    Keyword::KexAlgorithms,
    Keyword::HostKeyAlgorithms,
    Keyword::PubkeyAcceptedAlgorithms,
];

/// The part of the text that a line belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Area {
    Global,
    /// `Match all`.
    MatchAll,
    /// Any other `Match`.
    MatchSome,
}

/// Values that apply to every connection.
struct Base {
    /// The first values, also from `Match all`. They count for keywords that sshd
    /// reads once.
    global: Layer,
    /// The first values from `Match all`. They replace the global ones for
    /// keywords that sshd reads for each connection.
    all: Layer,
    addresses: Addresses,
}

/// The `ListenAddress` lines.
#[derive(Default)]
struct Addresses {
    count: u32,
    with_port: u32,
    /// The first line that covers all addresses.
    everywhere: Option<u32>,
}

/// Runs the audit.
pub(crate) fn run(text: &[u8], context: Context, sink: &mut dyn FnMut(Finding)) {
    if text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF") {
        sink(Finding::new(Severity::High, FindingKind::Utf16, 0));
        return;
    }
    if let Some((line, _)) = lines(text).find(|(_, line)| line.contains(&0)) {
        // sshd joins this line and the next one, so other lines count than it
        // seems.
        sink(Finding::new(Severity::High, FindingKind::NulByte, line));
        return;
    }
    let content = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text);
    if content.len() != text.len() {
        sink(Finding::new(Severity::High, FindingKind::ByteOrderMark, 1));
    }

    let base = collect(content, context.input);
    let mut report = Report {
        context,
        base: &base,
        area: Area::Global,
        is_version_match: false,
        block: None,
        findings: 0,
        obsolete: Once::default(),
        defaults: Once::default(),
        is_wrong_input: false,
        sink,
    };
    for (number, line) in lines(content) {
        report.line(number, line);
    }
    report.finish_block();
    report.finish();
}

/// The first pass.
fn collect(text: &[u8], input: Input) -> Base {
    let mut base = Base {
        global: Layer::new(),
        all: Layer::new(),
        addresses: Addresses::default(),
    };
    let mut area = Area::Global;
    for (line, content) in lines(text) {
        let Line::Setting(word, rest) = split_line(content) else {
            continue;
        };
        let Some(entry) = lookup(|name| word.is(name)) else {
            continue;
        };
        let keyword = match entry.role {
            Role::Match => {
                area = conditions(rest).map_or(Area::MatchSome, |conditions| conditions.area);
                continue;
            }
            Role::Judged(keyword) if area != Area::MatchSome => keyword,
            _ => continue,
        };
        let (value, _) = read(keyword, rest, input);
        let setting = Setting { value, line };
        base.global.set_first(keyword, setting);
        if area == Area::MatchAll && entry.place == Place::Anywhere {
            base.all.set_first(keyword, setting);
        }
        if keyword == Keyword::ListenAddress {
            let addresses = &mut base.addresses;
            addresses.count = addresses.count.saturating_add(1);
            if let Ok(listen) = listen(rest) {
                let port = u32::from(listen.has_port);
                addresses.with_port = addresses.with_port.saturating_add(port);
                if listen.is_everywhere {
                    addresses.everywhere.get_or_insert(line);
                }
            }
        }
    }
    base
}

/// What a `Match` line says.
struct Conditions {
    area: Area,
    /// The version of sshd is the only condition.
    is_version_only: bool,
}

/// Reads the conditions of a `Match` line. `None` if sshd does not accept them.
fn conditions(rest: &[u8]) -> Option<Conditions> {
    const WITH_VALUE: [&str; 8] = [
        "user", "group", "host", "address", "localaddress", "localport", "rdomain", "version",
    ];
    let mut tokens = Tokens::new(rest);
    if !tokens.are_closed() {
        return None;
    }
    let mut is_version_only = true;
    let mut is_first = true;
    while let Some(token) = tokens.next() {
        if token.is_ignoring_case("all") {
            // It must stand alone. sshd lets an empty argument pass.
            let is_alone = is_first && tokens.next().map_or(true, |next| next.is_empty());
            return is_alone.then_some(Conditions {
                area: Area::MatchAll,
                is_version_only: false,
            });
        }
        is_first = false;
        if token.is_ignoring_case("invalid-user") {
            is_version_only = false;
            continue;
        }
        let name = WITH_VALUE.iter().find(|name| starts_with_name(&token, name))?;
        let has_value = if token.is_ignoring_case(name) {
            tokens.next().is_some_and(|value| !value.is_empty())
        } else {
            // `user=x`; the name is followed by `=`.
            token.bytes().nth(name.len() + 1).is_some()
        };
        if !has_value {
            return None;
        }
        is_version_only &= *name == "version";
    }
    (!is_first).then_some(Conditions {
        area: Area::MatchSome,
        is_version_only,
    })
}

/// `true` for `name` and for `name=` with anything behind it.
fn starts_with_name(token: &Token<'_>, name: &str) -> bool {
    let mut bytes = token.bytes();
    let has_name = name.bytes().all(|expected| {
        bytes.next().is_some_and(|byte| byte.to_ascii_lowercase() == expected)
    });
    has_name && matches!(bytes.next(), None | Some(b'='))
}

/// A finding that is reported once with a count.
#[derive(Default)]
struct Once {
    line: u32,
    count: u32,
}

impl Once {
    fn add(&mut self, line: u32) {
        if self.line == 0 {
            self.line = line;
        }
        self.count = self.count.saturating_add(1);
    }
}

/// A `Match` block that applies to some connections.
struct Block {
    line: u32,
    layer: Layer,
    /// Keywords with a finding about their value in this block.
    is_told: [bool; COUNT],
}

/// The second pass.
struct Report<'a> {
    context: Context,
    base: &'a Base,
    area: Area,
    is_version_match: bool,
    block: Option<Block>,
    /// Number of findings so far.
    findings: usize,
    obsolete: Once,
    /// Lists that build on a default of an unknown version.
    defaults: Once,
    is_wrong_input: bool,
    sink: &'a mut dyn FnMut(Finding),
}

impl<'a> Report<'a> {
    fn push(&mut self, finding: Finding) {
        let scope = if self.block.is_some() {
            Scope::SomeConnections
        } else {
            Scope::Everywhere
        };
        self.findings = self.findings.saturating_add(1);
        (self.sink)(finding.in_scope(scope));
    }

    fn report(&mut self, severity: Severity, kind: FindingKind, line: u32) {
        self.push(Finding::new(severity, kind, line));
    }

    fn base_view(&self) -> View<'a> {
        View {
            layers: [None, Some(&self.base.all), Some(&self.base.global)],
            context: self.context,
        }
    }

    fn line(&mut self, line: u32, content: &[u8]) {
        if is_misleading(content) {
            self.report(Severity::Medium, FindingKind::MisleadingCharacter, line);
        }
        let (word, rest) = match split_line(content) {
            Line::Blank => return,
            Line::Skipped => {
                self.report(Severity::Medium, FindingKind::LineIgnored, line);
                return;
            }
            Line::Setting(word, rest) => (word, rest),
        };
        let is_file = self.context.input == Input::File;
        let Some(entry) = lookup(|name| word.is(name)) else {
            // In the output of `sshd -T` it is a keyword of the distribution.
            let severity = if is_file { Severity::Medium } else { Severity::Low };
            self.report(severity, FindingKind::KeywordUnknown, line);
            return;
        };
        if is_file && self.context.version.is_some_and(|version| entry.is_newer_than(version)) {
            self.report(Severity::High, FindingKind::KeywordTooNew, line);
        }
        if self.area == Area::MatchSome && entry.place == Place::Global {
            // `Match version` is evaluated at the start, and if it fits, all
            // keywords are allowed.
            let severity = if self.is_version_match {
                Severity::Medium
            } else {
                Severity::High
            };
            self.report(severity, FindingKind::NotInMatch, line);
            return;
        }
        match entry.role {
            Role::Judged(keyword) => self.judged(keyword, entry, line, rest),
            Role::Match => self.match_line(line, rest),
            Role::Include => self.include(line, rest),
            Role::Other | Role::OtherRaw | Role::Obsolete => self.other(entry.role, line, rest),
        }
    }

    /// Keywords that are not judged. The output of `sshd -T` has no quotation
    /// marks and may have empty values, so nothing is checked there.
    fn other(&mut self, role: Role, line: u32, rest: &[u8]) {
        if role == Role::Obsolete {
            self.obsolete.add(line);
        }
        if self.context.input == Input::Effective {
            return;
        }
        let tokens = Tokens::new(rest);
        let is_missing = match role {
            Role::Other => tokens.clone().next().is_none(),
            _ => rest.is_empty(),
        };
        if !tokens.are_closed() {
            self.report(Severity::High, FindingKind::QuoteOpen, line);
        } else if is_missing {
            self.report(Severity::High, FindingKind::ArgumentMissing, line);
        }
    }

    fn include(&mut self, line: u32, rest: &[u8]) {
        self.wrong_input(line);
        let tokens = Tokens::new(rest);
        if !tokens.are_closed() {
            self.report(Severity::High, FindingKind::QuoteOpen, line);
        } else if tokens.clone().next().is_none() {
            self.report(Severity::High, FindingKind::ArgumentMissing, line);
        }
        // The files win over the lines below, and in a `Match` block over the
        // global values.
        let below = self.base.global.first_line_after(line);
        let severity = if self.area != Area::Global || below.is_some() {
            Severity::Medium
        } else {
            Severity::Low
        };
        let related = if self.area == Area::Global { below } else { None };
        let finding = Finding::new(severity, FindingKind::Include, line);
        self.push(finding.related_to(related.unwrap_or(0)));
    }

    /// `sshd -T` prints neither `Match` nor `Include`.
    fn wrong_input(&mut self, line: u32) {
        if self.context.input == Input::Effective && !self.is_wrong_input {
            self.is_wrong_input = true;
            self.report(Severity::High, FindingKind::WrongInput, line);
        }
    }

    fn match_line(&mut self, line: u32, rest: &[u8]) {
        self.finish_block();
        self.wrong_input(line);
        let conditions = conditions(rest);
        if conditions.is_none() {
            self.report(Severity::High, FindingKind::MatchInvalid, line);
        }
        self.area = conditions.as_ref().map_or(Area::MatchSome, |conditions| conditions.area);
        self.is_version_match = conditions.is_some_and(|conditions| conditions.is_version_only);
        if self.area == Area::MatchSome {
            self.block = Some(Block {
                line,
                layer: Layer::new(),
                is_told: [false; COUNT],
            });
        }
    }

    fn judged(&mut self, keyword: Keyword, entry: &Entry, line: u32, rest: &[u8]) {
        let before = self.findings;
        let (value, problem) = read(keyword, rest, self.context.input);
        if let Some(problem) = problem {
            let (severity, kind) = match problem {
                Problem::QuoteOpen => (Severity::High, FindingKind::QuoteOpen),
                Problem::Missing => (Severity::High, FindingKind::ArgumentMissing),
                Problem::Extra => (Severity::High, FindingKind::ArgumentExtra(keyword)),
                Problem::Invalid => (Severity::High, FindingKind::ValueInvalid(keyword)),
                Problem::Unclear => (Severity::Low, FindingKind::ValueUnclear(keyword)),
            };
            self.report(severity, kind, line);
        }

        let setting = Setting { value, line };
        // Among the blocks that match, the first value counts, so an earlier
        // `Match all` wins over this block.
        let earlier = self.base.all.get(keyword);
        let earlier = earlier.filter(|all| all.line < line && !keyword.accumulates());
        // The value that counts in this part of the text.
        let first = match &mut self.block {
            Some(_) if earlier.is_some() => earlier,
            Some(block) => {
                block.layer.set_first(keyword, setting);
                block.layer.get(keyword)
            }
            None if self.area == Area::MatchAll && entry.place == Place::Anywhere => {
                self.base.all.get(keyword)
            }
            None => self.base.global.get(keyword),
        };
        if value != Value::Invalid {
            if keyword.accumulates() {
                self.names(keyword, line, rest);
            } else if let Some(first) = first.filter(|first| first.line != line) {
                self.ignored(keyword, setting, first);
            } else {
                self.first_value(keyword, setting, rest);
            }
        }
        if self.findings != before {
            self.tell(line);
        }
    }

    /// Notes that a line of the current block has a finding.
    fn tell(&mut self, line: u32) {
        if let Some(block) = &mut self.block {
            for keyword in ALL {
                let is_line = block.layer.get(keyword).is_some_and(|setting| setting.line == line);
                if let Some(is_told) = block.is_told.get_mut(keyword as usize) {
                    *is_told |= is_line;
                }
            }
        }
    }

    /// A later value for a keyword of which only the first one counts.
    fn ignored(&mut self, keyword: Keyword, setting: Setting, first: Setting) {
        let is_comparable = setting.value != Value::Opaque && first.value != Value::Opaque;
        if is_comparable && setting.value == first.value {
            return;
        }
        let is_weaker = looseness(keyword, setting.value) > looseness(keyword, first.value);
        let severity = if is_comparable && is_weaker {
            Severity::Low
        } else {
            Severity::Medium
        };
        let kind = FindingKind::ValueIgnored(keyword);
        self.push(Finding::new(severity, kind, setting.line).related_to(first.line));
    }

    /// The value that counts, unless `Match all` replaces it.
    fn first_value(&mut self, keyword: Keyword, setting: Setting, rest: &[u8]) {
        match self.area {
            // `Match all` comes later and has its own line.
            Area::Global if self.base.all.get(keyword).is_some() => return,
            Area::MatchAll => {
                let global = self.base.global.get(keyword);
                let replaced = global.filter(|global| {
                    global.line != setting.line
                        && (global.value != setting.value || global.value == Value::Opaque)
                });
                if let Some(global) = replaced {
                    let kind = FindingKind::MatchAllOverrides(keyword);
                    let finding = Finding::new(Severity::Low, kind, setting.line);
                    self.push(finding.related_to(global.line));
                }
            }
            _ => {}
        }
        let Some(first) = Tokens::new(rest).next() else {
            return;
        };
        if family(keyword).is_some() {
            self.algorithms(keyword, setting.line, &first);
            return;
        }
        if keyword == Keyword::AuthorizedKeysFile {
            self.keys_files(setting, rest);
            return;
        }
        let Some((severity, kind)) = self.single_value(keyword, setting.value, &first) else {
            return;
        };
        self.report(severity, kind, setting.line);
    }

    /// Findings that need one value only, at most with `DisableForwarding`.
    fn single_value(
        &self,
        keyword: Keyword,
        value: Value,
        first: &Token<'_>,
    ) -> Option<(Severity, FindingKind)> {
        Some(match (keyword, value) {
            (Keyword::PubkeyAuthentication, Value::Flag(false)) => {
                (Severity::Low, FindingKind::PubkeyOff)
            }
            (Keyword::StrictModes, Value::Flag(false)) => {
                (Severity::Medium, FindingKind::StrictModesOff)
            }
            (Keyword::PermitUserEnvironment, Value::Flag(true)) => {
                // `LD_PRELOAD` and similar run code before any restriction.
                let severity = if first.is("yes") || has_risky_name(first) {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                (severity, FindingKind::UserEnvironment)
            }
            (
                Keyword::AuthorizedKeysCommand
                | Keyword::AuthorizedPrincipalsCommand
                | Keyword::TrustedUserCaKeys
                | Keyword::GssapiAuthentication,
                Value::Flag(true),
            ) => (Severity::Info, FindingKind::OtherSource(keyword)),
            // Up to 9.9 `DisableForwarding` missed X11 and the agent, up to 10.3
            // tunnels.
            (Keyword::X11Forwarding, Value::Flag(true)) if !self.is_disabled(10, 0) => {
                (Severity::Low, FindingKind::X11Forwarding)
            }
            (Keyword::PermitTunnel, Value::Flag(true)) if !self.is_disabled(10, 4) => {
                (Severity::Medium, FindingKind::Tunnel)
            }
            (Keyword::MaxAuthTries, Value::Number(0)) => {
                (self.lockout_severity(), FindingKind::NoLoginPossible)
            }
            (Keyword::MaxAuthTries, Value::Number(7..)) => {
                (Severity::Low, FindingKind::ManyAuthTries)
            }
            (Keyword::LoginGraceTime, Value::Number(0)) => {
                (Severity::Medium, FindingKind::LoginGraceUnlimited)
            }
            (Keyword::LoginGraceTime, Value::Number(121..)) => {
                (Severity::Low, FindingKind::LoginGraceLong)
            }
            (Keyword::LogLevel, Value::Log(Log::Quiet)) => {
                (Severity::Medium, FindingKind::LogQuiet)
            }
            (Keyword::LogLevel, Value::Log(Log::Debug)) => (Severity::Low, FindingKind::LogDebug),
            (Keyword::Protocol, _)
                if !self.context.is_since(7, 4)
                    && Parts::new(first.bytes()).any(|part| part.as_str() == Some("1")) =>
            {
                (Severity::High, FindingKind::ProtocolOne)
            }
            _ => return None,
        })
    }

    /// `true` if `DisableForwarding` is on and works in the stated version.
    fn is_disabled(&self, major: u8, minor: u8) -> bool {
        let block = self.block.as_ref().map(|block| &block.layer);
        let view = View {
            layers: [block, Some(&self.base.all), Some(&self.base.global)],
            context: self.context,
        };
        self.context.is_since(major, minor)
            && view.flag(Keyword::DisableForwarding).value == Some(true)
    }

    /// Letting nobody in is often intended for some users.
    fn lockout_severity(&self) -> Severity {
        if self.block.is_some() {
            Severity::Low
        } else {
            Severity::High
        }
    }

    fn keys_files(&mut self, setting: Setting, rest: &[u8]) {
        if setting.value == Value::Flag(false) {
            self.report(Severity::Low, FindingKind::KeysFileNone, setting.line);
        } else if Tokens::new(rest).any(|file| is_shared_file(&file)) {
            self.report(Severity::Low, FindingKind::KeysFileShared, setting.line);
        }
    }

    fn algorithms(&mut self, keyword: Keyword, line: u32, list: &Token<'_>) {
        let Some(family) = family(keyword) else {
            return;
        };
        let check = algorithm::check(family, list, self.context.version);
        // sshd accepts no certificates as authorities.
        let has_certificate = keyword == Keyword::CaSignatureAlgorithms
            && list.bytes().next() != Some(b'-')
            && Parts::new(list.bytes()).any(|name| is_certificate(&name));
        if check.is_invalid || has_certificate {
            let kind = FindingKind::AlgorithmListInvalid(keyword);
            self.report(Severity::High, kind, line);
        }
        if check.has_gap {
            self.report(Severity::Low, FindingKind::AlgorithmListGap(keyword), line);
        }
        // sshd refuses to start with a name that its version does not have.
        let unknown = match self.context.input {
            Input::File => Severity::Medium,
            Input::Effective => Severity::Low,
        };
        for (count, severity, kind) in [
            (check.weak, Severity::Medium, FindingKind::WeakAlgorithm(keyword)),
            (check.legacy, Severity::Low, FindingKind::LegacyAlgorithm(keyword)),
            (check.unknown, unknown, FindingKind::UnknownAlgorithm(keyword)),
        ] {
            if count > 0 {
                self.push(Finding::new(severity, kind, line).counted(count));
            }
        }
        if check.uses_default {
            self.default_list(keyword, line, Some(list));
        }
    }

    /// Judges the default behind a list that is missing (line 0) or adds to it.
    fn default_list(&mut self, keyword: Keyword, line: u32, list: Option<&Token<'_>>) {
        let Some(version) = self.context.compared_version() else {
            self.defaults.add(line);
            return;
        };
        let severity = match worst_default(keyword, version, list) {
            Some(Rating::Weak) => Severity::Medium,
            Some(_) => Severity::Low,
            None => return,
        };
        self.report(severity, FindingKind::WeakDefault(keyword), line);
    }

    /// `AllowUsers` and similar lists.
    fn names(&mut self, keyword: Keyword, line: u32, rest: &[u8]) {
        let (is_users, is_allowed) = match keyword {
            Keyword::AllowUsers => (true, true),
            Keyword::DenyUsers => (true, false),
            Keyword::AllowGroups => (false, true),
            Keyword::DenyGroups => (false, false),
            _ => return,
        };
        let (mut is_open, mut is_negated, mut has_comma) = (false, false, false);
        for token in Tokens::new(rest) {
            let name = NameCheck::new(&token, is_users);
            // `DenyUsers *@host` denies one host only.
            is_open |= name.is_open && (is_allowed || !name.has_host);
            is_negated |= name.is_negated;
            has_comma |= name.has_comma;
        }
        if is_open && is_allowed {
            self.report(Severity::Low, FindingKind::LoginListOpen(keyword), line);
        } else if is_open {
            self.report(self.lockout_severity(), FindingKind::NoLoginPossible, line);
        }
        if is_negated {
            self.report(Severity::Medium, FindingKind::PatternNegated(keyword), line);
        }
        if has_comma {
            self.report(Severity::Medium, FindingKind::PatternComma(keyword), line);
        }
    }

    /// Judges a `Match` block as a whole.
    fn finish_block(&mut self) {
        let Some(block) = self.block.take() else {
            return;
        };
        let Block {
            line: match_line,
            layer,
            mut is_told,
        } = block;
        let base = self.base_view();
        let view = View {
            layers: [Some(&layer), Some(&self.base.all), Some(&self.base.global)],
            context: self.context,
        };
        judge(&view, &mut |fact| {
            // Info findings about a block only repeat what its lines say.
            if fact.severity == Severity::Info || has_fact(&base, &fact) {
                return;
            }
            let is_here = layer.has_line(fact.line);
            let severity = match fact.kind {
                FindingKind::NoLoginPossible => Severity::Low,
                _ => fact.severity,
            };
            let finding = if is_here {
                Finding::new(severity, fact.kind, fact.line)
            } else {
                // The block changes what another line means.
                Finding::new(severity, fact.kind, match_line).related_to(fact.line)
            };
            self.findings = self.findings.saturating_add(1);
            (self.sink)(finding.in_scope(Scope::SomeConnections));
            for keyword in ALL {
                let setting = layer.get(keyword);
                if let Some(is_told) = is_told.get_mut(keyword as usize) {
                    *is_told |= is_here && setting.is_some_and(|setting| setting.line == fact.line);
                }
            }
        });

        for keyword in ALL {
            let Some(setting) = layer.get(keyword) else {
                continue;
            };
            let global = base.get(keyword);
            let is_weaker = if keyword.accumulates() {
                // The list of the block replaces the global one.
                global.is_some()
            } else {
                looseness(keyword, setting.value) > base_looseness(&base, keyword)
            };
            let is_told = is_told.get(keyword as usize).copied().unwrap_or(false);
            if is_weaker && !is_told {
                let kind = FindingKind::MatchLoosens(keyword);
                let finding = Finding::new(Severity::Low, kind, setting.line)
                    .related_to(global.map_or(0, |global| global.line))
                    .in_scope(Scope::SomeConnections);
                self.findings = self.findings.saturating_add(1);
                (self.sink)(finding);
            }
        }
    }

    /// Findings that need the whole text.
    fn finish(&mut self) {
        let view = self.base_view();
        judge(&view, &mut |fact| {
            let finding = Finding::new(fact.severity, fact.kind, fact.line);
            (self.sink)(finding.counted(fact.count));
        });

        if view.get(Keyword::AllowUsers).is_none() && view.get(Keyword::AllowGroups).is_none() {
            self.report(Severity::Info, FindingKind::NoLoginList, 0);
        }
        self.listening(&view);
        self.missing(&view);

        for (once, severity, kind) in [
            (&self.obsolete, Severity::Info, FindingKind::KeywordIgnored),
            (&self.defaults, Severity::Low, FindingKind::AlgorithmDefaults),
        ] {
            if once.count > 0 {
                (self.sink)(Finding::new(severity, kind, once.line).counted(once.count));
            }
        }
        if self.context.input == Input::Effective {
            self.report(Severity::Info, FindingKind::OneConnection, 0);
        } else if self.context.version.is_some() && self.context.compared_version().is_none() {
            self.report(Severity::Low, FindingKind::VersionUnchecked, 0);
        }
    }

    fn listening(&mut self, view: &View<'_>) {
        let addresses = &self.base.addresses;
        let is_file = self.context.input == Input::File;
        let everywhere = match addresses.everywhere {
            // Without any address, sshd listens on all.
            None if addresses.count == 0 && is_file => Some(0),
            line => line,
        };
        if let Some(line) = everywhere {
            self.report(Severity::Info, FindingKind::ListensEverywhere, line);
        }
        // `sshd -T` prints both in any case.
        let has_ports = addresses.count > 0 && addresses.with_port == addresses.count;
        if let Some(port) = view.get(Keyword::Port).filter(|_| is_file && has_ports) {
            self.report(Severity::Low, FindingKind::PortIgnored, port.line);
        }
    }

    /// Judged keywords that the text does not have.
    fn missing(&mut self, view: &View<'_>) {
        let mut missing = count_missing(view, &STEADY);
        if self.context.input == Input::Effective {
            missing += count_missing(view, &LISTS) + count_missing(view, &[Keyword::UsePam]);
            if missing > 0 {
                self.push(Finding::new(Severity::Low, FindingKind::NotPrinted, 0).counted(missing));
            }
            return;
        }

        for keyword in LISTS {
            if view.get(keyword).is_none() {
                self.default_list(keyword, 0, None);
            }
        }
        if self.context.compared_version().is_some() {
            missing += count_missing(view, &LISTS)
                + count_missing(view, &[
                    Keyword::PermitRootLogin,
                    Keyword::PasswordAuthentication,
                    Keyword::UsePam,
                ]);
            missing += u32::from(!view.keyboard().0.is_given);
        }
        if missing > 0 {
            let finding = Finding::new(Severity::Info, FindingKind::DefaultsAssumed, 0);
            self.push(finding.counted(missing));
        }
    }
}

fn count_missing(view: &View<'_>, keywords: &[Keyword]) -> u32 {
    let missing = keywords.iter().filter(|keyword| view.get(**keyword).is_none());
    u32::try_from(missing.count()).unwrap_or(u32::MAX)
}

/// `true` if the view gives the same finding, at least as serious.
fn has_fact(view: &View<'_>, fact: &Fact) -> bool {
    let mut is_found = false;
    judge(view, &mut |other| {
        is_found |= other.kind == fact.kind && other.severity >= fact.severity;
    });
    is_found
}

/// How weak the value outside of `Match` blocks is. Unknown counts as strict, so
/// that a weak value in a block is reported.
fn base_looseness(view: &View<'_>, keyword: Keyword) -> u32 {
    let value = match keyword {
        Keyword::KbdInteractiveAuthentication | Keyword::ChallengeResponseAuthentication => {
            view.keyboard().0.value.map(Value::Flag)
        }
        _ => view.state(keyword).value,
    };
    value.map_or(0, |value| looseness(keyword, value))
}

/// What is unusual about an entry of `AllowUsers` and similar lists.
struct NameCheck {
    /// Matches every name.
    is_open: bool,
    is_negated: bool,
    has_comma: bool,
    /// Limited to a host.
    has_host: bool,
}

impl NameCheck {
    fn new(token: &Token<'_>, is_user: bool) -> Self {
        let separators = token.bytes().enumerate().filter(|(_, byte)| is_user && *byte == b'@');
        let host = separators.map(|(index, _)| index).last();
        let name = token.bytes().take(host.unwrap_or(usize::MAX));
        Self {
            is_open: name.clone().all(|byte| matches!(byte, b'*' | b'?'))
                && name.clone().any(|byte| byte == b'*'),
            is_negated: name.clone().next() == Some(b'!'),
            has_comma: name.clone().any(|byte| byte == b','),
            has_host: host.is_some(),
        }
    }
}

/// `true` for a key algorithm with a certificate, `false` for a pattern.
fn is_certificate(name: &Short) -> bool {
    name.as_str().is_some_and(|name| name.contains("-cert") && !name.contains(['*', '?']))
}

/// `true` if a list of environment variables has a wildcard or a variable of the
/// dynamic linker.
fn has_risky_name(list: &Token<'_>) -> bool {
    Parts::new(list.bytes()).any(|part| match part.as_str() {
        Some(name) => name.contains(['*', '?']) || name.starts_with("LD_"),
        None => true,
    })
}

/// `true` for a path outside of home directories that is the same for every user.
/// sshd replaces `~` by the home directory of root.
fn is_shared_file(path: &Token<'_>) -> bool {
    let mut bytes = path.bytes();
    if !matches!(bytes.next(), Some(b'/' | b'~')) {
        return false;
    }
    let mut after_percent = false;
    for byte in bytes {
        if after_percent && matches!(byte, b'u' | b'U' | b'h') {
            return false;
        }
        // `%%` is a percent sign.
        after_percent = byte == b'%' && !after_percent;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(text: &str) -> Token<'_> {
        Tokens::new(text.as_bytes()).next().unwrap()
    }

    #[test]
    fn match_conditions() {
        let read = |text: &str| {
            conditions(text.as_bytes())
                .map(|conditions| (conditions.area == Area::MatchAll, conditions.is_version_only))
        };
        assert_eq!(read("all"), Some((true, false)));
        assert_eq!(read("ALL # comment"), Some((true, false)));
        for text in ["User alice", "user=alice", "USER=alice group x", "invalid-user", "host a,b"] {
            assert_eq!(read(text), Some((false, false)), "{text}");
        }
        assert_eq!(read("version OpenSSH_9.*"), Some((false, true)));
        assert_eq!(read("version x user y"), Some((false, false)));
        for text in [
            "", "# all", "all user x", "user x all", "user", "user=", "user \"\"", "users x",
            "name=x", "user x y", "\"all",
        ] {
            assert_eq!(read(text), None, "{text}");
        }
    }

    #[test]
    fn names() {
        let check = |text: &str| {
            let check = NameCheck::new(&token(text), true);
            (check.is_open, check.is_negated, check.has_comma, check.has_host)
        };
        assert_eq!(check("alice"), (false, false, false, false));
        assert_eq!(check("*"), (true, false, false, false));
        assert_eq!(check("?*@192.0.2.0/24"), (true, false, false, true));
        assert_eq!(check("a*"), (false, false, false, false));
        assert_eq!(check("??"), (false, false, false, false));
        assert_eq!(check("!root"), (false, true, false, false));
        assert_eq!(check("alice,bob"), (false, false, true, false));
        // Lists of addresses may have commas and negations.
        assert_eq!(check("alice@a@!b,c"), (false, false, false, true));
        // Groups have no host.
        assert!(!NameCheck::new(&token("*@x"), false).is_open);
    }

    #[test]
    fn shared_files() {
        for path in ["/etc/ssh/keys", "~/.ssh/keys", "/keys/%%u", "/keys/%i"] {
            assert!(is_shared_file(&token(path)), "{path}");
        }
        for path in [".ssh/authorized_keys", "%h/keys", "/keys/%u", "/keys/%%%u", "/k/%U"] {
            assert!(!is_shared_file(&token(path)), "{path}");
        }
    }

    #[test]
    fn environment_names() {
        assert!(has_risky_name(&token("LANG,LD_PRELOAD")));
        assert!(has_risky_name(&token("*")));
        assert!(!has_risky_name(&token("LANG,No")));
    }
}
