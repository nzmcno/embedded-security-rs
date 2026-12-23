//! Rules, and what they give away.

use crate::alias::{self, Aliases, Expansion, Item, Kind, Member, Work};
use crate::command::{self, Command, Fault, What};
use crate::defaults::Globals;
use crate::finding::Severity::{self, Info, Low, Medium};
use crate::finding::{Finding, FindingKind, Place, Report, Tally};
use crate::include::Visitor;
use crate::judge::{is_root, Grant, Password, Power, Subject, Subjects, Tallies};
use crate::path::is_writable;
use crate::policy::{Policy, Program, Version};
use crate::programs::Right;
use crate::secret;
use crate::text::{Buffer, Cursor, Label, Shape, SpecOption, Tag, Word};

/// Refused commands that are compared with later rules.
const MAX_REFUSED: usize = 32;

#[derive(Clone, Copy)]
struct Refused<'a> {
    users: Cursor<'a>,
    command: Command<'a>,
    place: Place,
    is_cancelled: bool,
}

/// First time through the texts: aliases can be used before they are defined, and the
/// last global setting counts for every rule.
pub(crate) struct Collector<'a> {
    program: Program,
    pub(crate) aliases: Aliases<'a>,
    pub(crate) globals: Globals,
    pub(crate) work: Work,
    number: u32,
}

impl Collector<'_> {
    pub(crate) const fn new(program: Program) -> Self {
        Self {
            program,
            aliases: Aliases::new(),
            globals: Globals::new(),
            work: Work::new(),
            number: 0,
        }
    }
}

impl<'a> Visitor<'a> for Collector<'a> {
    fn statement(&mut self, cursor: &mut Cursor<'a>) {
        if let Some(sign) = cursor.defaults() {
            if sign != b' ' {
                return;
            }
            // sudo drops the whole line if it has an error. The numbers rise all the
            // same, as in the second time.
            let is_whole = is_whole(*cursor);
            while let Some(setting) = cursor.setting() {
                self.number = self.number.saturating_add(1);
                if is_whole {
                    self.globals.note(self.number, &setting, self.program);
                }
                if !cursor.take(b',') {
                    return;
                }
            }
        } else if let Some((kind, _)) = alias::keyword(cursor) {
            while let Some(alias) = alias::head(cursor, kind) {
                if self.aliases.find(kind, alias.name).is_none() && !self.aliases.add(alias) {
                    self.work.stop_at(alias.place);
                }
                if !skip_list(kind, cursor) || !cursor.take(b':') {
                    return;
                }
            }
        }
    }
}

/// Whether the settings can be read up to the end of the line.
fn is_whole(mut cursor: Cursor<'_>) -> bool {
    while cursor.setting().is_some() {
        if !cursor.take(b',') {
            return cursor.is_end();
        }
    }
    false
}

fn skip_list(kind: Kind, cursor: &mut Cursor<'_>) -> bool {
    loop {
        let is_read = if kind == Kind::Command {
            command::read(cursor, true).is_ok()
        } else {
            Member::read(cursor, kind).is_some()
        };
        if !is_read {
            return false;
        }
        if !cursor.take(b',') {
            return true;
        }
    }
}

/// Second time through the texts: judges every line.
pub(crate) struct Audit<'a, 'r> {
    pub(crate) policy: &'r Policy<'r>,
    pub(crate) aliases: Aliases<'a>,
    pub(crate) globals: Globals,
    pub(crate) work: Work,
    pub(crate) tallies: Tallies,
    pub(crate) report: &'r mut dyn Report,
    /// Number of global settings so far, as in the first time.
    pub(crate) number: u32,
    refused: [Option<Refused<'a>>; MAX_REFUSED],
}

/// The users of a rule, and what was reported for it.
struct Rule<'a> {
    users: Cursor<'a>,
    subject: Subject,
    refusals: Tally,
    /// Whether every command is allowed.
    has_all: bool,
    has_command: bool,
    /// The highest severity reported for an open environment.
    environment: Option<Severity>,
}

/// The parts in front of a command. They stay in force for the later ones, which can be
/// more serious. So each finding about them comes again if its severity rises.
struct Terms<'a> {
    power: Power,
    /// All run-as users but root.
    is_all_but_root: bool,
    /// The highest severity reported for that.
    not_root: Option<Severity>,
    /// `false` for `NOPASSWD`
    password: Option<bool>,
    setenv: Option<bool>,
    chroot: Option<Word<'a>>,
    /// The highest severity reported for `chroot`.
    open_chroot: Option<Severity>,
    /// `CWD=*`, until it is reported.
    has_free_directory: bool,
}

impl<'a> Visitor<'a> for Audit<'a, '_> {
    fn statement(&mut self, cursor: &mut Cursor<'a>) {
        let result = if let Some(sign) = cursor.defaults() {
            self.defaults(sign, cursor)
        } else if let Some((kind, is_short)) = alias::keyword(cursor) {
            if is_short {
                self.need(Some(Version::new(1, 9, 0, 0)), true, cursor.place());
            }
            self.definitions(kind, cursor)
        } else {
            self.rule(cursor)
        };
        match result {
            Ok(()) => {}
            Err(Fault::Syntax) => self.tallies.syntax.add(cursor.place()),
            Err(Fault::Relative) => self.tallies.relative.add(cursor.place()),
        }
    }
}

impl<'a, 'r> Audit<'a, 'r> {
    pub(crate) fn new(
        policy: &'r Policy<'r>,
        collected: Collector<'a>,
        tallies: Tallies,
        report: &'r mut dyn Report,
    ) -> Self {
        Self {
            policy,
            aliases: collected.aliases,
            globals: collected.globals,
            work: collected.work,
            tallies,
            report,
            number: 0,
            refused: [None; MAX_REFUSED],
        }
    }

    /// Reports what is known only after all texts.
    pub(crate) fn finish(mut self) {
        if let Some(place) = self.work.looped {
            self.report
                .add(Finding::new(Medium, FindingKind::AliasLoop).at(place));
        }
        if let Some(place) = self.work.limit {
            self.tallies.limit.add(place);
        }
        self.tallies.report(self.report);
        let mut unused = Tally::NONE;
        for place in self.aliases.unused() {
            unused.add(place);
        }
        unused.report(Low, FindingKind::AliasUnused, self.report);
    }

    /// Counts something that the program may not understand.
    fn need(&mut self, since: Option<Version>, is_in_sudo_rs: bool, place: Place) {
        if self.policy.program.may_lack(since, is_in_sudo_rs) {
            self.tallies.not_supported.add(place);
        }
    }

    fn definitions(&mut self, kind: Kind, cursor: &mut Cursor<'a>) -> Result<(), Fault> {
        loop {
            let alias = alias::head(cursor, kind).ok_or(Fault::Syntax)?;
            if let Some((_, first)) = self.aliases.find(kind, alias.name) {
                let is_first = first.place.file == alias.place.file
                    && first.list.left() == alias.list.left();
                if !is_first {
                    self.report.add(
                        Finding::new(Medium, FindingKind::AliasTwice)
                            .at(alias.place)
                            .related(Some(first.place)),
                    );
                }
            }
            if kind == Kind::Command {
                loop {
                    let command = command::read(cursor, true)?;
                    self.command(&command);
                    if !cursor.take(b',') {
                        break;
                    }
                }
            } else {
                self.members(kind, cursor)?;
            }
            if !cursor.take(b':') {
                break;
            }
        }
        if cursor.is_end() {
            Ok(())
        } else {
            Err(Fault::Syntax)
        }
    }

    /// Reads a list as it stands in the text and looks up its aliases.
    pub(crate) fn members(&mut self, kind: Kind, cursor: &mut Cursor<'a>) -> Result<(), Fault> {
        loop {
            let member = Member::read(cursor, kind).ok_or(Fault::Syntax)?;
            self.named(kind, member.alias(), member.place);
            let first = member.word.bytes().next();
            let is_address = kind == Kind::Host
                && (first.is_some_and(|b| b.is_ascii_digit())
                    || member.word.bytes().any(|b| b == b':'));
            if is_address || first == Some(b'+') {
                self.need(None, false, member.place);
            }
            if !cursor.take(b',') {
                return Ok(());
            }
        }
    }

    fn named(&mut self, kind: Kind, name: Option<&[u8]>, place: Place) {
        if name.is_some_and(|name| !self.aliases.note(kind, name)) {
            self.tallies.undefined.add(place);
        }
    }

    /// The same for a command.
    pub(crate) fn command(&mut self, command: &Command<'a>) {
        let place = command.place;
        self.named(Kind::Command, command.alias(), place);
        if command.has_digest {
            self.need(None, false, place);
        }
        let is_regex = matches!(command.what, What::Regex) || command.args.shape == Shape::Regex;
        if is_regex {
            self.need(Some(Version::new(1, 9, 10, 0)), false, place);
        }
        if matches!(command.what, What::List) {
            self.need(Some(Version::new(1, 9, 13, 0)), true, place);
        }
        if command.args.shape == Shape::Open && !command.args.has_only_last_star() {
            self.need(None, false, place);
        }
    }

    pub(crate) fn subject(&mut self, users: Cursor<'a>) -> Subject {
        let mut subjects = Subjects::default();
        let mut expansion = Expansion::list(Kind::User, users);
        while let Some(member) = expansion.next::<Member<'a>>(&self.aliases, &mut self.work) {
            match (member.word.is_all(), member.is_negated()) {
                (true, false) => subjects.add_everyone(),
                // Nobody from the names in front of it.
                (true, true) => subjects = Subjects::default(),
                (false, false) => subjects.add(member.word.bytes(), self.policy),
                (false, true) => {}
            }
        }
        subjects.result()
    }

    /// Whether the list is only `ALL`.
    fn is_every_host(&mut self, hosts: Cursor<'a>) -> bool {
        let mut expansion = Expansion::list(Kind::Host, hosts);
        let mut is_every = true;
        while let Some(member) = expansion.next::<Member<'a>>(&self.aliases, &mut self.work) {
            is_every &= member.word.is_all() && !member.is_negated();
        }
        is_every
    }

    fn rule(&mut self, cursor: &mut Cursor<'a>) -> Result<(), Fault> {
        let place = cursor.place();
        let users = *cursor;
        self.members(Kind::User, cursor)?;
        let mut rule = Rule {
            users,
            subject: self.subject(users),
            refusals: Tally::NONE,
            has_all: false,
            has_command: false,
            environment: None,
        };
        let result = self.hosts(&mut rule, cursor);
        // Also if the rest of the line cannot be read.
        if rule.subject == Subject::Everyone && rule.has_command && !rule.has_all {
            self.report
                .add(Finding::new(Low, FindingKind::Everyone).at(place));
        }
        rule.refusals
            .report(Medium, FindingKind::Refusal, self.report);
        result
    }

    /// `host = commands : host = commands`
    fn hosts(&mut self, rule: &mut Rule<'a>, cursor: &mut Cursor<'a>) -> Result<(), Fault> {
        loop {
            cursor.skip_blanks();
            let place = cursor.place();
            let hosts = *cursor;
            self.members(Kind::Host, cursor)?;
            if !cursor.take(b'=') {
                return Err(Fault::Syntax);
            }
            if rule.subject != Subject::Root && !self.is_every_host(hosts) {
                let is_affected = self
                    .policy
                    .program
                    .may_be_within(Version::new(1, 8, 8, 0), Version::new(1, 9, 17, 0));
                let severity = if is_affected { Medium } else { Low };
                self.report
                    .add(Finding::new(severity, FindingKind::HostLimit).at(place));
            }
            self.commands(rule, cursor)?;
            if !cursor.take(b':') {
                break;
            }
        }
        if cursor.is_end() {
            Ok(())
        } else {
            Err(Fault::Syntax)
        }
    }

    /// The commands behind one equals sign.
    fn commands(&mut self, rule: &mut Rule<'a>, cursor: &mut Cursor<'a>) -> Result<(), Fault> {
        let mut terms = Terms {
            power: self.globals.runas,
            is_all_but_root: false,
            not_root: None,
            password: None,
            setenv: None,
            chroot: None,
            open_chroot: None,
            has_free_directory: false,
        };
        let mut is_carried = false;
        loop {
            if cursor.take(b'(') {
                (terms.power, terms.is_all_but_root) = self.runas(cursor)?;
                terms.not_root = None;
            }
            let has_password_tag = self.labels(rule, &mut terms, cursor)?;
            let start = *cursor;
            let direct = command::read(cursor, true)?;
            self.command(&direct);

            let needs_password = terms.password.unwrap_or(self.globals.authenticate);
            let grant = Grant {
                subject: rule.subject,
                power: terms.power,
                password: if needs_password {
                    self.globals.password()
                } else {
                    Password::Missing
                },
            };
            if grant.full().is_some() {
                self.terms(&mut terms, grant, direct.place);
                if terms.password == Some(false) && !has_password_tag && !is_carried {
                    is_carried = true;
                    self.report
                        .add(Finding::new(Info, FindingKind::NoPasswordCarried).at(direct.place));
                }
            }

            let mut expansion = Expansion::single(Kind::Command, start);
            while let Some(item) = expansion.next::<Command<'a>>(&self.aliases, &mut self.work) {
                let related = direct.alias().map(|_| item.place);
                self.secret(&item);
                if item.is_negated() {
                    self.refuse(rule, &item, direct.place);
                } else if item.alias().is_none() {
                    // An alias that is not defined allows nothing.
                    let is_open = terms.setenv.unwrap_or(self.globals.setenv)
                        || self.globals.keeps_dangerous();
                    self.allow(rule, &item, grant, is_open, direct.place, related);
                }
            }
            if !cursor.take(b',') {
                return Ok(());
            }
        }
    }

    /// The part in round brackets, behind the first one. `true` for all but root.
    fn runas(&mut self, cursor: &mut Cursor<'a>) -> Result<(Power, bool), Fault> {
        cursor.skip_blanks();
        let mut result = (Power::Own, false);
        if !matches!(cursor.byte(), Some(b')' | b':')) {
            let users = *cursor;
            self.members(Kind::Runas, cursor)?;
            result = self.power(users);
        }
        if cursor.take(b':') {
            cursor.skip_blanks();
            if cursor.byte() != Some(b')') {
                self.members(Kind::Runas, cursor)?;
                if result.0 == Power::Own {
                    result.0 = Power::Other;
                }
            }
        }
        if cursor.take(b')') {
            Ok(result)
        } else {
            Err(Fault::Syntax)
        }
    }

    fn power(&mut self, users: Cursor<'a>) -> (Power, bool) {
        let mut has_all = false;
        let mut has_root = false;
        let mut expansion = Expansion::list(Kind::Runas, users);
        while let Some(member) = expansion.next::<Member<'a>>(&self.aliases, &mut self.work) {
            let is_allowed = !member.is_negated();
            if member.word.is_all() {
                has_all = is_allowed;
                has_root = is_allowed;
            } else {
                // Root is in its own group.
                let is_group = member.word.starts_with(b'%');
                if is_root(member.word.bytes().skip(usize::from(is_group))) {
                    has_root = is_allowed;
                }
            }
        }
        let power = if has_root { Power::Root } else { Power::Other };
        (power, has_all && !has_root)
    }

    /// Options and tags in front of a command. `true` if one is about the password.
    fn labels(
        &mut self,
        rule: &Rule<'a>,
        terms: &mut Terms<'a>,
        cursor: &mut Cursor<'a>,
    ) -> Result<bool, Fault> {
        let mut has_password_tag = false;
        let mut has_tag = false;
        while let Some(label) = cursor.label().map_err(|()| Fault::Syntax)? {
            let place = cursor.place();
            match label {
                Label::Tag(tag) => {
                    has_tag = true;
                    match tag {
                        Tag::Password(is_needed) => {
                            terms.password = Some(is_needed);
                            has_password_tag = true;
                        }
                        Tag::Setenv(is_on) => terms.setenv = Some(is_on),
                        Tag::Follow if rule.subject != Subject::Root => self.report.add(
                            Finding::new(Medium, FindingKind::DefaultWeak)
                                .at(place)
                                .option("FOLLOW"),
                        ),
                        Tag::Intercept(_) => {
                            self.need(Some(Version::new(1, 9, 8, 0)), false, place);
                        }
                        Tag::Follow | Tag::Other => {}
                    }
                }
                // sudo wants the options first.
                Label::Option(..) if has_tag => return Err(Fault::Syntax),
                Label::Option(option, value) => {
                    let new = Some(Version::new(1, 9, 3, 0));
                    match option {
                        SpecOption::Chroot => {
                            terms.chroot = Some(value);
                            terms.open_chroot = None;
                            self.need(new, false, place);
                        }
                        SpecOption::Cwd => {
                            terms.has_free_directory = value.is("*");
                            self.need(new, true, place);
                        }
                        SpecOption::AppArmor => {}
                        SpecOption::Other => self.need(None, false, place),
                    }
                }
            }
        }
        Ok(has_password_tag)
    }

    /// Findings about the parts in front of a command.
    fn terms(&mut self, terms: &mut Terms<'a>, grant: Grant, place: Place) {
        let program = self.policy.program;
        let as_root = Grant {
            power: Power::Root,
            ..grant
        };
        if terms.is_all_but_root && program.may_be_before(Version::new(1, 8, 28, 0)) {
            let severity = as_root.full();
            if let (Some(severity), true) = (severity, terms.not_root < severity) {
                terms.not_root = Some(severity);
                self.report
                    .add(Finding::new(severity, FindingKind::RunasNotRoot).at(place));
            }
        }
        if let Some(path) = terms.chroot {
            // CVE-2023-27320
            let is_flawed =
                program.may_be_within(Version::new(1, 9, 8, 0), Version::new(1, 9, 13, 1));
            let is_open = is_flawed
                || path.is("*")
                || is_writable(Buffer::literal(path.bytes()).text());
            let severity = if is_open {
                grant.full().map_or(Low, |full| full.max(Low))
            } else {
                Low
            };
            if terms.open_chroot < Some(severity) {
                terms.open_chroot = Some(severity);
                self.report
                    .add(Finding::new(severity, FindingKind::RuleChroot).at(place));
            }
        }
        if terms.has_free_directory {
            terms.has_free_directory = false;
            self.report
                .add(Finding::new(Low, FindingKind::RuleDirectory).at(place));
        }
    }

    fn secret(&mut self, command: &Command<'a>) {
        if secret::is_likely(Buffer::command(command.args.raw).text()) {
            self.report
                .add(Finding::new(Medium, FindingKind::Secret).at(command.place));
        }
    }

    fn refuse(&mut self, rule: &mut Rule<'a>, command: &Command<'a>, place: Place) {
        if rule.subject == Subject::Root {
            return;
        }
        rule.refusals.add(place);
        match self.refused.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => {
                *slot = Some(Refused {
                    users: rule.users,
                    command: *command,
                    place,
                    is_cancelled: false,
                });
            }
            None => self.work.stop_at(place),
        }
    }

    /// Judges a command that the rule allows.
    fn allow(
        &mut self,
        rule: &mut Rule<'a>,
        command: &Command<'a>,
        grant: Grant,
        is_environment_open: bool,
        place: Place,
        related: Option<Place>,
    ) {
        // A rule for root, or only as oneself, takes no refusal back.
        let Some(full) = grant.full() else {
            return;
        };
        self.cancel(rule.users, command, place);
        let right = command.right(self.policy.program);
        rule.has_command = true;
        rule.has_all |= right == Right::Everything;
        if right == Right::Unknown {
            self.tallies.unknown_command.add(place);
        }
        if let Some(finding) = grant.finding(right) {
            self.report.add(finding.at(place).related(related));
        }
        let is_limited = matches!(right, Right::Unknown | Right::Review(_));
        if is_limited && command.args.shape == Shape::Open {
            self.report.add(
                Finding::new(full.min(Low), FindingKind::ArgumentWildcard)
                    .at(place)
                    .related(related),
            );
        }
        let runs_as_target = !matches!(command.what, What::Edit | What::List);
        let is_worse = rule.environment < Some(full);
        if is_environment_open && runs_as_target && !right.is_full() && is_worse {
            rule.environment = Some(full);
            self.report
                .add(Finding::new(full, FindingKind::RuleEnvironment).at(place));
        }
    }

    /// Looks for refusals that this command takes back.
    fn cancel(&mut self, users: Cursor<'a>, command: &Command<'a>, place: Place) {
        for index in 0..MAX_REFUSED {
            let Some(Some(refused)) = self.refused.get(index).copied() else {
                return;
            };
            if refused.is_cancelled
                || !command.can_allow(&refused.command)
                || !self.may_share(users, refused.users)
            {
                continue;
            }
            if let Some(Some(refused)) = self.refused.get_mut(index) {
                refused.is_cancelled = true;
            }
            self.report.add(
                Finding::new(Medium, FindingKind::RefusalCancelled)
                    .at(refused.place)
                    .related(Some(place)),
            );
        }
    }

    /// Whether a user can be in both lists. `false` only if all names are plain and
    /// different.
    fn may_share(&mut self, first: Cursor<'a>, second: Cursor<'a>) -> bool {
        let mut outer = Expansion::list(Kind::User, first);
        while let Some(one) = outer.next::<Member<'a>>(&self.aliases, &mut self.work) {
            if one.is_negated() {
                continue;
            }
            let mut inner = Expansion::list(Kind::User, second);
            while let Some(other) = inner.next::<Member<'a>>(&self.aliases, &mut self.work) {
                let is_open = !is_plain(one.word) || !is_plain(other.word);
                if !other.is_negated() && (is_open || one.word.is_same(other.word)) {
                    return true;
                }
            }
        }
        // The rest of the lists was not read.
        self.work.limit.is_some()
    }
}

/// The name of one user, not of a group, and no number.
fn is_plain(word: Word<'_>) -> bool {
    !word.is_all() && !matches!(word.bytes().next(), Some(b'%' | b'+' | b'#'))
}
