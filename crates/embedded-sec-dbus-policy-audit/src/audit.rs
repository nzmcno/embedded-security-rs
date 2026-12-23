//! The judgement: which findings a configuration has.

use crate::address::{addresses, is_temporary, Address};
use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::input::{Bus, ConfigFile};
use crate::item::Item;
use crate::rule::{self, Denies, Kind, Relation, Rule, Subject, Who};
use crate::text;
use crate::value::{Value, MAX_TEXT};
use crate::walk::{walk, Step};
use crate::xml::{Problem, Tag};

/// Files that are read.
pub(crate) const MAX_FILES: usize = 128;

/// Limits above these are reported. The first is the largest message that the
/// specification of D-Bus allows. The others are this crate's own choice.
const LARGEST_MESSAGE: i64 = 134_217_728;
const MANY_BYTES: i64 = 536_870_912;
const MANY: i64 = 100_000;
/// In milliseconds.
const LONG: i64 = 600_000;

pub(crate) fn audit(files: &[ConfigFile<'_>], bus: Bus, report: &mut Report<'_>) {
    if files.is_empty() {
        report(Finding::new(Severity::High, FindingKind::NoFiles));
        return;
    }
    if files.len() > MAX_FILES {
        let finding = Finding::new(Severity::High, FindingKind::TooManyFiles);
        report(finding.at(Place::new(MAX_FILES, 0)));
    }
    let files = files.get(..MAX_FILES).unwrap_or(files);

    // An allow can stand in front of the deny that it lifts, so the denies are
    // collected first.
    let mut denies = Denies::new();
    let mut main = None;
    let mut order = 0u32;
    for (index, file) in files.iter().enumerate() {
        let Ok(text) = text::decode(file.text) else {
            continue;
        };
        walk(text, &mut |step| match step {
            Step::Start(item, _) if item.is_main() => {
                main.get_or_insert(index);
            }
            Step::Rule(rule) => {
                order = order.saturating_add(1);
                if !rule.is_allow {
                    denies.add(&rule, Place::new(index, rule.tag.line), order);
                }
            }
            _ => {}
        });
    }

    let mut audit = Audit {
        files,
        bus,
        report,
        denies,
        main,
        file: 0,
        order: 0,
        comment: None,
        has_include: false,
        has_reported_order: false,
        has_reported_session: false,
        has_user: false,
        has_auth: false,
        has_limit: false,
        allow_anonymous: None,
        anonymous: None,
        per_user: None,
        completed: None,
    };
    for (index, file) in files.iter().enumerate() {
        audit.file(index, file);
    }
    audit.finish();
}

struct Audit<'f, 'a, 'r, 'p> {
    files: &'f [ConfigFile<'a>],
    bus: Bus,
    report: &'r mut Report<'p>,
    denies: Denies<'a>,
    /// The first file with settings of the bus itself.
    main: Option<usize>,
    file: usize,
    /// Number of the rule in all files.
    order: u32,
    // About this file.
    /// Line of the first comment that has a protection, and their number.
    comment: Option<(u32, u32)>,
    has_include: bool,
    has_reported_order: bool,
    // About all files.
    has_reported_session: bool,
    has_user: bool,
    has_auth: bool,
    has_limit: bool,
    allow_anonymous: Option<Place>,
    /// `<auth>ANONYMOUS</auth>`.
    anonymous: Option<Place>,
    /// Connections for one user, and for all.
    per_user: Option<(i64, Place)>,
    completed: Option<i64>,
}

impl<'a> Audit<'_, 'a, '_, '_> {
    fn place(&self, line: u32) -> Place {
        Place::new(self.file, line)
    }

    fn push(&mut self, severity: Severity, kind: FindingKind, line: u32) {
        self.push_counted(severity, kind, line, 1);
    }

    fn push_counted(&mut self, severity: Severity, kind: FindingKind, line: u32, count: u32) {
        let place = self.place(line);
        (self.report)(Finding::new(severity, kind).at(place).counted(count));
    }

    fn file(&mut self, index: usize, file: &ConfigFile<'a>) {
        self.file = index;
        self.comment = None;
        self.has_include = false;
        self.has_reported_order = false;
        if !file.name.is_empty() && !file.name.ends_with(".conf") {
            self.push(Severity::Low, FindingKind::NameNotRead, 0);
        }
        let text = match text::decode(file.text) {
            Ok(text) => text,
            Err(line) => {
                self.push(Severity::High, FindingKind::Encoding, line);
                return;
            }
        };
        if let Some((line, count)) = text::find_lines(text, text::is_misleading) {
            let kind = FindingKind::MisleadingCharacter;
            self.push_counted(Severity::Medium, kind, line, count);
        }
        if let Some((line, count)) = text::find_lines(text, text::has_secret) {
            self.push_counted(Severity::Medium, FindingKind::SecretInText, line, count);
        }
        walk(text, &mut |step| self.step(step));
        if let Some((line, count)) = self.comment {
            self.push_counted(Severity::Low, FindingKind::ProtectionInComment, line, count);
        }
    }

    fn step(&mut self, step: Step<'_, 'a>) {
        match step {
            Step::Problem(problem, line) => {
                let (severity, kind) = match problem {
                    Problem::Syntax => (Severity::High, FindingKind::Syntax),
                    Problem::Entity => (Severity::High, FindingKind::EntityUnknown),
                    Problem::Declarations => (Severity::Medium, FindingKind::Declarations),
                    Problem::Encoding => (Severity::Medium, FindingKind::EncodingDeclared),
                    Problem::TooDeep => (Severity::High, FindingKind::TooDeep),
                };
                self.push(severity, kind, line);
            }
            Step::Comment(comment, line) => {
                if text::has_protection(comment) {
                    let (first, count) = self.comment.unwrap_or((line, 0));
                    self.comment = Some((first, count.saturating_add(1)));
                }
            }
            Step::StrayText(line) => self.push(Severity::Medium, FindingKind::StrayText, line),
            Step::NotBusConfig(line) => self.push(Severity::High, FindingKind::NotBusConfig, line),
            Step::Unknown(line) => self.push(Severity::Medium, FindingKind::ElementUnknown, line),
            Step::Misplaced(item, line) => {
                self.push(Severity::Medium, FindingKind::ElementMisplaced(item), line);
            }
            Step::Start(item, tag) => self.start(item, tag),
            Step::Setting(item, tag, value) => self.setting(item, tag, value),
            Step::Rule(rule) => self.rule(&rule),
        }
    }

    fn start(&mut self, item: Item, tag: &Tag<'a>) {
        if tag.unknown > 0 {
            let kind = FindingKind::AttributeUnknown;
            self.push_counted(Severity::Medium, kind, tag.line, tag.unknown);
        }
        for attribute in Item::attributes() {
            if tag.has(attribute) && !attribute.belongs_to(item) {
                let kind = FindingKind::AttributeMisplaced(attribute);
                self.push(Severity::Medium, kind, tag.line);
            }
        }
        match item {
            Item::Include | Item::IncludeDir => self.has_include = true,
            Item::Policy => {
                let subject = Subject::of(tag);
                if subject.is_unclear {
                    self.push(Severity::Medium, FindingKind::PolicyUnclear, tag.line);
                } else if subject.is_console() {
                    self.push(Severity::Low, FindingKind::AtConsole, tag.line);
                }
                if self.has_include
                    && !self.has_reported_order
                    && !subject.is_mandatory()
                    && self.files.len() > 1
                {
                    self.has_reported_order = true;
                    self.push(Severity::Low, FindingKind::RulesAfterInclude, tag.line);
                }
            }
            _ => {}
        }
    }

    // Settings of the bus.

    fn invalid(&mut self, item: Item, line: u32) {
        self.push(Severity::Medium, FindingKind::ValueInvalid(item), line);
    }

    fn setting(&mut self, item: Item, tag: &Tag<'a>, value: Value<'a>) {
        let line = tag.line;
        match item {
            Item::Apparmor => match tag.get(Item::Mode) {
                Some(mode) if mode.is("disabled") => {
                    self.push(Severity::Low, FindingKind::ApparmorDisabled, line);
                }
                Some(mode) if !mode.is_one_of(&["enabled", "required"]) => {
                    self.invalid(Item::Mode, line);
                }
                _ => {}
            },
            Item::AllowAnonymous => self.allow_anonymous = Some(self.place(line)),
            _ => {}
        }
        if !item.has_text() {
            return;
        }
        let mut buffer = [0; MAX_TEXT];
        let text = value.decode(&mut buffer).unwrap_or_default();
        if text.is_empty() {
            self.invalid(item, line);
            return;
        }
        match item {
            Item::Type => {
                let other = match self.bus {
                    Bus::System => "session",
                    Bus::Session => "system",
                };
                if text == other {
                    self.push(Severity::Medium, FindingKind::TypeDiffers, line);
                }
            }
            Item::User => {
                self.has_user = true;
                if self.bus == Bus::System && matches!(text, "root" | "0") {
                    self.push(Severity::Medium, FindingKind::BusAsRoot, line);
                }
            }
            Item::Auth => self.auth(text, line),
            Item::Listen => self.listen(text, line),
            Item::Include | Item::IncludeDir => {
                self.temporary(item, text, line);
                self.include(item, tag, text);
            }
            Item::ServiceDir | Item::ServiceHelper => self.temporary(item, text, line),
            Item::Limit => self.limit(tag, text),
            _ => {}
        }
    }

    fn auth(&mut self, mechanism: &str, line: u32) {
        self.has_auth = true;
        if mechanism.eq_ignore_ascii_case("ANONYMOUS") {
            self.anonymous = Some(self.place(line));
        } else if mechanism.eq_ignore_ascii_case("DBUS_COOKIE_SHA1") {
            self.push(Severity::Low, FindingKind::AuthCookie, line);
        } else if mechanism != "EXTERNAL" {
            self.push(Severity::Medium, FindingKind::AuthUnknown, line);
        }
    }

    fn listen(&mut self, text: &str, line: u32) {
        for address in addresses(text) {
            let (severity, kind) = match address {
                Address::Local => continue,
                Address::Temporary => (
                    match self.bus {
                        Bus::System => Severity::Medium,
                        Bus::Session => Severity::Low,
                    },
                    FindingKind::PathTemporary(Item::Listen),
                ),
                Address::Abstract => (Severity::Low, FindingKind::ListenAbstract),
                Address::Loopback => (Severity::Medium, FindingKind::ListenLoopback),
                Address::Remote => (Severity::High, FindingKind::ListenRemote),
                Address::Unclear => (Severity::Medium, FindingKind::ListenUnclear),
            };
            self.push(severity, kind, line);
        }
    }

    /// Files and programs from a place where every user can write.
    fn temporary(&mut self, item: Item, path: &str, line: u32) {
        if is_temporary(path) == Some(true) {
            self.push(Severity::High, FindingKind::PathTemporary(item), line);
        } else if path.split('/').any(|part| part == "..") {
            self.invalid(item, line);
        }
    }

    fn include(&mut self, item: Item, tag: &Tag<'a>, path: &str) {
        for attribute in [
            Item::IgnoreMissing,
            Item::IfSelinuxEnabled,
            Item::SelinuxRootRelative,
        ] {
            let value = tag.get(attribute);
            if value.is_some_and(|value| !value.is_one_of(&["yes", "no"])) {
                self.invalid(attribute, tag.line);
            }
        }
        let is_directory = item == Item::IncludeDir;
        let own = self.file;
        let is_supplied = self
            .files
            .iter()
            .enumerate()
            .any(|(index, file)| index != own && file.is_included_by(path, is_directory));
        if !is_supplied {
            let severity = if tag.is(Item::IgnoreMissing, "yes") {
                Severity::Low
            } else {
                Severity::Medium
            };
            self.push(severity, FindingKind::IncludeNotSupplied(item), tag.line);
        }
    }

    fn limit(&mut self, tag: &Tag<'a>, text: &str) {
        self.has_limit = true;
        let line = tag.line;
        let name = tag.get(Item::Name).map(Value::raw);
        let Some(limit) = name.and_then(Item::limit) else {
            self.invalid(Item::Name, line);
            return;
        };
        let number = match text.parse::<i64>() {
            Ok(number) if number >= 0 || limit == Item::ReplyTimeout => number,
            _ => {
                self.invalid(limit, line);
                return;
            }
        };
        let is_system = self.bus == Bus::System;
        let is_high = match limit {
            Item::MaxMessageSize => number > LARGEST_MESSAGE,
            // Programs of one user can only harm each other.
            _ if !is_system => false,
            Item::MaxIncomingBytes | Item::MaxOutgoingBytes | Item::MaxContainerMetadataBytes => {
                number > MANY_BYTES
            }
            Item::AuthTimeout | Item::PendingFdTimeout => number > LONG,
            // How long a service needs to start or to answer is not judged.
            Item::ServiceStartTimeout | Item::ReplyTimeout => false,
            _ => number > MANY,
        };
        if is_high {
            self.push(Severity::Low, FindingKind::LimitHigh(limit), line);
        }
        match limit {
            Item::MaxConnectionsPerUser => self.per_user = Some((number, self.place(line))),
            Item::MaxCompletedConnections => self.completed = Some(number),
            _ => {}
        }
    }

    // Rules.

    fn rule(&mut self, rule: &Rule<'_, 'a>) {
        self.order = self.order.saturating_add(1);
        let line = rule.tag.line;
        let kind = rule::kind(rule.tag);
        // Who may connect is not a question inside of a policy for one user or group.
        let is_out_of_place = kind == Kind::Connect && rule.subject.is_named();
        if kind == Kind::Empty {
            self.push(Severity::Medium, FindingKind::RuleEmpty, line);
            return;
        }
        if kind == Kind::Conflict || is_out_of_place {
            self.push(Severity::Medium, FindingKind::RuleConflict, line);
            return;
        }
        for attribute in Item::attributes() {
            let Some(value) = rule.tag.get(attribute) else {
                continue;
            };
            if rule::is_superfluous(rule.tag, kind, attribute) {
                self.push(Severity::Medium, FindingKind::AttributeMisplaced(attribute), line);
            } else if !rule::is_valid(attribute, value) {
                self.invalid(attribute, line);
            }
        }
        self.portability(rule);
        if rule.is_allow {
            match self.bus {
                Bus::System => self.allow(kind, rule),
                Bus::Session => self.allow_in_session(kind, rule.tag),
            }
            self.compare(rule);
        } else if kind == Kind::Send {
            self.deny_send(rule.tag);
        }
    }

    /// Attributes that not every bus takes in the same way.
    fn portability(&mut self, rule: &Rule<'_, 'a>) {
        let tag = rule.tag;
        let is_alone = |member, interface, path| {
            tag.has(member) && !tag.has(interface) && !tag.has(path)
        };
        if is_alone(Item::SendMember, Item::SendInterface, Item::SendPath)
            || is_alone(Item::ReceiveMember, Item::ReceiveInterface, Item::ReceivePath)
        {
            self.push(Severity::Medium, FindingKind::MemberAlone, tag.line);
        }
        if rule::destination_prefix(tag).is_some() {
            // A bus that does not know the attribute ignores an allow that has nothing
            // else. Another allow then holds for every destination, and a deny either
            // for every destination or not at all.
            let is_only = Item::attributes().all(|attribute| {
                matches!(attribute, Item::SendDestinationPrefix | Item::Log)
                    || !tag.has(attribute)
            });
            let severity = if rule.is_allow && is_only {
                Severity::Low
            } else {
                Severity::Medium
            };
            self.push(severity, FindingKind::PrefixNotPortable, tag.line);
        }
    }

    fn allow_in_session(&mut self, kind: Kind, tag: &Tag<'a>) {
        let is_open = match kind {
            Kind::Connect => {
                let is_root = tag.is(Item::User, "root") || tag.is(Item::User, "0");
                let is_any = tag.is(Item::User, "*") || tag.is(Item::Group, "*");
                if !is_root {
                    let severity = if is_any {
                        Severity::High
                    } else {
                        Severity::Medium
                    };
                    self.push(severity, FindingKind::OthersConnect, tag.line);
                }
                false
            }
            Kind::Own => tag.is(Item::Own, "*"),
            Kind::Send => {
                rule::passes_calls(tag)
                    && rule::limit(tag, Item::SendDestination).is_none()
                    && rule::destination_prefix(tag).is_none()
            }
            _ => tag.is(Item::Eavesdrop, "true"),
        };
        if is_open && !self.has_reported_session {
            self.has_reported_session = true;
            self.push(Severity::Info, FindingKind::SessionOpen, tag.line);
        }
    }

    fn allow(&mut self, kind: Kind, rule: &Rule<'_, 'a>) {
        let who = rule.subject.who;
        let tag = rule.tag;
        let line = tag.line;
        if who == Who::Root {
            // Root can do all of this without the bus.
            return;
        }
        if tag.is(Item::Eavesdrop, "true") && matches!(kind, Kind::Send | Kind::Receive) {
            self.push(by_who(who, Severity::High), FindingKind::Eavesdrop, line);
        }
        let is_unrequested = tag.is(Item::SendRequestedReply, "false")
            || tag.is(Item::ReceiveRequestedReply, "false");
        if is_unrequested && rule::passes_replies(tag) {
            let severity = by_who(who, Severity::Low);
            self.push(severity, FindingKind::UnrequestedReply, line);
        }
        match kind {
            Kind::Own => self.allow_own(who, tag),
            Kind::Send if rule::passes_calls(tag) => self.allow_calls(who, tag),
            // That every user may connect is usual for a system bus.
            _ => {}
        }
    }

    fn allow_own(&mut self, who: Who, tag: &Tag<'a>) {
        let is_broad = tag
            .get(Item::OwnPrefix)
            .is_some_and(|prefix| prefix.parts() < 3);
        let (severity, kind) = if tag.is(Item::Own, "*") {
            (by_who(who, Severity::High), FindingKind::OwnAny)
        } else if who == Who::Everyone {
            (Severity::High, FindingKind::OwnByAll)
        } else if is_broad {
            (Severity::Medium, FindingKind::OwnPrefixBroad)
        } else {
            return;
        };
        self.push(severity, kind, tag.line);
    }

    /// A send rule that is about method calls.
    fn allow_calls(&mut self, who: Who, tag: &Tag<'a>) {
        let interface = rule::limit(tag, Item::SendInterface);
        let is_limited = interface.is_some()
            || rule::limit(tag, Item::SendPath).is_some()
            || rule::limit(tag, Item::SendMember).is_some();
        let prefix = rule::destination_prefix(tag);
        let (severity, kind) = if prefix.is_some_and(|prefix| prefix.parts() < 3) {
            // A few prefixes of one part, such as `org`, cover nearly every service.
            let severity = if !is_limited && prefix.is_some_and(|prefix| prefix.parts() < 2) {
                Severity::High
            } else {
                Severity::Medium
            };
            (by_who(who, severity), FindingKind::SendPrefixBroad)
        } else if prefix.is_none() && rule::limit(tag, Item::SendDestination).is_none() {
            if !is_limited {
                (by_who(who, Severity::High), FindingKind::SendAnywhere)
            } else {
                // Nearly every service has this interface, and with it all properties
                // can be set. A path or member alone says nothing about the service.
                let is_common = interface.map_or(true, |interface| {
                    interface.is("org.freedesktop.DBus.Properties")
                });
                let severity = if is_common {
                    Severity::High
                } else {
                    Severity::Medium
                };
                (by_who(who, severity), FindingKind::SendWithoutDestination)
            }
        } else if !is_limited && who == Who::Everyone {
            (Severity::Info, FindingKind::WholeService)
        } else {
            return;
        };
        self.push(severity, kind, tag.line);
    }

    fn deny_send(&mut self, tag: &Tag<'a>) {
        if !rule::passes_calls(tag) {
            return;
        }
        let has_interface = rule::limit(tag, Item::SendInterface).is_some();
        let is_limited = has_interface
            || rule::limit(tag, Item::SendPath).is_some()
            || rule::limit(tag, Item::SendMember).is_some();
        let has_destination = rule::limit(tag, Item::SendDestination).is_some()
            || rule::destination_prefix(tag).is_some();
        if !has_destination && is_limited {
            let kind = FindingKind::DenyWithoutDestination;
            self.push(Severity::Medium, kind, tag.line);
        }
        if has_interface {
            self.push(Severity::Info, FindingKind::DenyByInterface, tag.line);
        }
    }

    fn compare(&mut self, allow: &Rule<'_, 'a>) {
        let found = self.denies.compare(allow, self.order, |file| {
            may_change_order(self.files, self.main, file, self.file)
        });
        let Some((relation, deny)) = found else {
            return;
        };
        let (severity, kind) = match relation {
            Relation::Lifted => (Severity::Medium, FindingKind::DenyLifted),
            Relation::DependsOnOrder => (Severity::Low, FindingKind::DenyOrder),
        };
        let place = self.place(allow.tag.line);
        (self.report)(
            Finding::new(severity, kind)
                .at(place)
                .related_to(Some(deny)),
        );
    }

    // What needs all files.

    fn finish(&mut self) {
        if let Some((place, count)) = self.denies.skipped {
            let finding = Finding::new(Severity::Medium, FindingKind::DeniesNotCompared);
            (self.report)(finding.at(place).counted(count));
        }
        if let Some(place) = self.allow_anonymous {
            let is_open = self.anonymous.is_some() || !self.has_auth;
            let finding = if is_open {
                Finding::new(Severity::High, FindingKind::Anonymous)
            } else {
                Finding::new(Severity::Medium, FindingKind::AnonymousPartial)
            };
            (self.report)(finding.at(place).related_to(self.anonymous));
        } else if let Some(place) = self.anonymous {
            let finding = Finding::new(Severity::Medium, FindingKind::AnonymousPartial);
            (self.report)(finding.at(place));
        }
        if let (Some((per_user, place)), Some(completed)) = (self.per_user, self.completed) {
            if self.bus == Bus::System && per_user >= completed {
                let finding = Finding::new(Severity::Low, FindingKind::LimitOneUser);
                (self.report)(finding.at(place));
            }
        }
        if self.main.is_none() {
            (self.report)(Finding::new(Severity::Info, FindingKind::MainFileMissing));
            return;
        }
        if !self.has_auth {
            (self.report)(Finding::new(Severity::Low, FindingKind::AuthMissing));
        }
        if self.bus == Bus::System && !self.has_user {
            (self.report)(Finding::new(Severity::Medium, FindingKind::BusAsRoot));
        }
        if self.bus == Bus::System && !self.has_limit {
            (self.report)(Finding::new(Severity::Info, FindingKind::LimitsDefault));
        }
    }
}

/// Whether the bus may read these two files in another order than the one in which
/// they were supplied. Files of one directory have no order. The main file is read
/// before the files that it includes, so there is doubt if it was supplied later.
fn may_change_order(
    files: &[ConfigFile<'_>],
    main: Option<usize>,
    one: usize,
    other: usize,
) -> bool {
    if one == other {
        return false;
    }
    if let Some(main) = main.filter(|main| *main == one || *main == other) {
        return main > one.min(other);
    }
    let directory = |index: usize| files.get(index).and_then(|file| file.directory());
    match (directory(one), directory(other)) {
        (Some(one), Some(other)) => one == other,
        _ => true,
    }
}

/// The severity for everybody, one step lower for one user or group.
fn by_who(who: Who, severity: Severity) -> Severity {
    match (who, severity) {
        (Who::Everyone, severity) => severity,
        (_, Severity::High) => Severity::Medium,
        (_, Severity::Medium) => Severity::Low,
        _ => Severity::Info,
    }
}
