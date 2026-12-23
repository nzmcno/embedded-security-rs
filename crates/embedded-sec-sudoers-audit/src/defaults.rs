//! `Defaults` lines.
//!
//! The last global setting of an option counts. Settings for users, hosts, commands or
//! run-as users are judged one by one.

use crate::alias::{Expansion, Item, Kind};
use crate::command::{self, Command, Fault};
use crate::finding::Severity::{self, High, Low, Medium};
use crate::finding::{Finding, FindingKind, Place};
use crate::judge::{is_root, Password, Power, Subject};
use crate::path::is_writable;
use crate::policy::{Program, Version};
use crate::rules::Audit;
use crate::secret;
use crate::settings::{self, Form, Known, Minutes, Role, SETTINGS};
use crate::text::{Buffer, Cursor, Operator, Setting, Word};
use crate::variables::{classify, Variable};

/// The global settings after all texts.
pub(crate) struct Globals {
    /// For each option the number of the setting that counts. For lists, those behind
    /// it count too.
    last: [u32; SETTINGS.len()],
    pub(crate) authenticate: bool,
    pub(crate) setenv: bool,
    /// As whom commands run if the rule does not say it.
    pub(crate) runas: Power,
    other_password: u8,
    /// Whether `env_check` and `env_keep` have a dangerous variable.
    keeps: [bool; 2],
    env_reset: bool,
    is_env_delete_weak: bool,
    has_logfile: bool,
    /// `None` if it is not set.
    pub(crate) secure_path: Option<bool>,
    pub(crate) pty: Option<bool>,
}

/// What the table says about a setting.
enum Reading {
    Unknown,
    /// sudo ignores it.
    Invalid,
    Valid(usize, &'static Known),
}

/// The value without escapes, empty if there is none.
fn value_of(setting: &Setting<'_>) -> Buffer {
    Buffer::pattern(setting.value.into_iter().flat_map(Word::bytes))
}

fn look_up(setting: &Setting<'_>, value: &[u8], program: Program) -> Reading {
    let Some(index) = settings::find(setting.name) else {
        return Reading::Unknown;
    };
    let Some(known) = SETTINGS.get(index) else {
        return Reading::Unknown;
    };
    let is_rs = program == Program::SudoRs;
    if is_rs && !settings::is_known_to_sudo_rs(known.name) {
        return Reading::Unknown;
    }
    let is_one_of = |names: &[&str]| names.iter().any(|name| name.as_bytes() == value);
    let is_valid = known.form.accepts(setting.operator, setting.is_negated)
        && (setting.value.is_none()
            || match known.role {
                Role::TimestampTimeout => match settings::minutes(value) {
                    Some(Minutes::Never) => !is_rs,
                    Some(Minutes::Some(_)) => true,
                    None => false,
                },
                Role::Tries => settings::minutes(value).is_some(),
                Role::TimestampType => {
                    is_one_of(&["ppid", "tty"]) || !is_rs && is_one_of(&["global", "kernel"])
                }
                Role::ListPassword => is_one_of(&["all", "always", "any", "never"]),
                _ => true,
            });
    if is_valid {
        Reading::Valid(index, known)
    } else {
        Reading::Invalid
    }
}

/// Names of variables in a list. An entry can be `NAME=value`.
fn variables(value: &[u8]) -> impl Iterator<Item = &[u8]> + '_ {
    value
        .split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty())
        .map(|word| word.split(|&b| b == b'=').next().unwrap_or_default())
}

impl Globals {
    pub(crate) const fn new() -> Self {
        Self {
            last: [0; SETTINGS.len()],
            authenticate: true,
            setenv: false,
            runas: Power::Root,
            other_password: 0,
            keeps: [false; 2],
            env_reset: true,
            is_env_delete_weak: false,
            has_logfile: false,
            secure_path: None,
            pty: None,
        }
    }

    /// Takes over a global setting. The numbers rise.
    pub(crate) fn note(&mut self, number: u32, setting: &Setting<'_>, program: Program) {
        let value = value_of(setting);
        let value = value.text();
        let Reading::Valid(index, known) = look_up(setting, value, program) else {
            return;
        };
        let is_on = !setting.is_negated;
        let is_added = matches!(setting.operator, Operator::Add | Operator::Remove);
        if known.form != Form::List || !is_added {
            if let Some(last) = self.last.get_mut(index) {
                *last = number;
            }
        }
        match known.role {
            Role::Authenticate => self.authenticate = is_on,
            Role::Setenv => self.setenv = is_on,
            Role::RunasDefault => {
                self.runas = if is_root(value.iter().copied()) {
                    Power::Root
                } else {
                    Power::Other
                };
            }
            Role::OtherPassword(bit) if is_on => self.other_password |= bit,
            Role::OtherPassword(bit) => self.other_password &= !bit,
            Role::EnvKeep => {
                let has_dangerous = setting.operator != Operator::Remove
                    && variables(value)
                        .any(|name| matches!(classify(name), Variable::Dangerous(_)));
                let [check, keep] = &mut self.keeps;
                let slot = if known.name == "env_keep" { keep } else { check };
                *slot = has_dangerous || is_added && *slot;
            }
            // Always on in sudo-rs.
            Role::EnvReset => self.env_reset = is_on || program == Program::SudoRs,
            Role::EnvDelete => {
                self.is_env_delete_weak |= setting.operator != Operator::Add;
            }
            Role::LogFile => self.has_logfile = is_on,
            Role::SecurePath => self.secure_path = Some(is_on),
            Role::Pty => self.pty = Some(is_on),
            _ => {}
        }
    }

    /// Whether a later global setting replaces this one.
    fn is_replaced(&self, number: u32, index: usize) -> bool {
        self.last.get(index).is_some_and(|&last| number < last)
    }

    pub(crate) const fn password(&self) -> Password {
        if self.other_password == 0 {
            Password::Own
        } else {
            Password::Target
        }
    }

    /// Whether variables of the user reach commands and change what they do. `setenv`
    /// is another way for that.
    pub(crate) const fn keeps_dangerous(&self) -> bool {
        let [check, keep] = self.keeps;
        check || keep || !self.env_reset && self.is_env_delete_weak
    }
}

/// For whom or what a line holds.
struct Scope {
    is_global: bool,
    is_command: bool,
    subject: Subject,
    /// Whether one of the commands leads to full rights.
    can_be_full: bool,
}

impl<'a> Audit<'a, '_> {
    /// A line behind the word `Defaults` and its sign.
    pub(crate) fn defaults(&mut self, sign: u8, cursor: &mut Cursor<'a>) -> Result<(), Fault> {
        let mut scope = Scope {
            is_global: sign == b' ',
            is_command: sign == b'!',
            subject: Subject::Some,
            can_be_full: true,
        };
        match sign {
            b':' => {
                let users = *cursor;
                self.members(Kind::User, cursor)?;
                scope.subject = self.subject(users);
            }
            b'@' => self.members(Kind::Host, cursor)?,
            b'>' => self.members(Kind::Runas, cursor)?,
            b'!' => scope.can_be_full = self.scope_commands(cursor)?,
            _ => {}
        }
        loop {
            let setting = cursor.setting().ok_or(Fault::Syntax)?;
            if scope.is_global {
                self.number = self.number.saturating_add(1);
            }
            self.setting(&setting, &scope);
            if !cursor.take(b',') {
                break;
            }
        }
        if cursor.is_end() {
            Ok(())
        } else {
            Err(Fault::Syntax)
        }
    }

    /// Reads the commands of `Defaults!…`. `true` if one leads to full rights.
    fn scope_commands(&mut self, cursor: &mut Cursor<'a>) -> Result<bool, Fault> {
        let mut can_be_full = false;
        loop {
            let start = *cursor;
            let command = command::read(cursor, false)?;
            self.command(&command);
            if command.alias().is_none() {
                can_be_full |= self.is_full(&command);
            } else {
                let mut expansion = Expansion::single(Kind::Command, start);
                while let Some(item) =
                    expansion.next::<Command<'a>>(&self.aliases, &mut self.work)
                {
                    can_be_full |= self.is_full(&item);
                }
            }
            if !cursor.take(b',') {
                return Ok(can_be_full);
            }
        }
    }

    fn is_full(&self, command: &Command<'a>) -> bool {
        !command.is_negated() && command.right(self.policy.program).is_full()
    }

    fn option(&mut self, severity: Severity, kind: FindingKind, place: Place, name: &'static str) {
        self.report
            .add(Finding::new(severity, kind).at(place).option(name));
    }

    fn setting(&mut self, setting: &Setting<'a>, scope: &Scope) {
        let place = setting.place;
        let buffer = value_of(setting);
        let value = buffer.text();
        if buffer.is_cut() {
            self.tallies.limit.add(place);
        }
        let program = self.policy.program;
        let (index, known) = match look_up(setting, value, program) {
            Reading::Valid(index, known) => (index, known),
            Reading::Unknown => return self.tallies.unknown_option.add(place),
            Reading::Invalid => return self.tallies.value.add(place),
        };
        let is_replaced = scope.is_global && self.globals.is_replaced(self.number, index);
        if is_replaced || scope.subject == Subject::Root {
            return;
        }
        let is_on = !setting.is_negated;
        let is_star = value == b"*";
        let has_open_path = is_on && value.split(|&b| b == b':').any(is_writable);
        let found = match known.role {
            Role::Plain | Role::RunasDefault => None,
            Role::Review => Some((Low, FindingKind::DefaultReview)),
            Role::Weak(bad, severity) => {
                (is_on == bad).then_some((severity, FindingKind::DefaultWeak))
            }
            Role::Path(severity) => has_open_path.then_some((severity, FindingKind::FileWritable)),
            Role::LogFile => has_open_path.then_some((Medium, FindingKind::FileWritable)),
            Role::Authenticate => {
                let severity = if scope.can_be_full { High } else { Low };
                (!is_on).then_some((severity, FindingKind::AuthenticationOff))
            }
            Role::EnvDelete => {
                (setting.operator != Operator::Add).then_some((Low, FindingKind::DefaultWeak))
            }
            Role::EnvKeep => {
                if is_on && setting.operator != Operator::Remove {
                    self.kept(value, place, scope);
                }
                None
            }
            Role::EnvReset => {
                let severity = if self.globals.is_env_delete_weak {
                    High
                } else {
                    Medium
                };
                (!is_on && program != Program::SudoRs)
                    .then_some((severity, FindingKind::EnvironmentKept))
            }
            Role::ExemptGroup => is_on.then_some((High, FindingKind::ExemptGroup)),
            Role::ListPassword => {
                (!is_on || value == b"never").then_some((Low, FindingKind::ListNoPassword))
            }
            Role::OtherPassword(_) => is_on.then_some((Low, FindingKind::PasswordOther)),
            Role::PasswordFeedback => {
                let first = Version::new(1, 7, 1, 0);
                // Not one of the patch levels of 1.8.30 is repaired.
                let last = Version::new(1, 8, 30, u8::MAX);
                let severity = if program.may_be_within(first, last) {
                    High
                } else {
                    Low
                };
                (is_on && program != Program::SudoRs)
                    .then_some((severity, FindingKind::PasswordFeedback))
            }
            Role::Pty => (!is_on).then_some((Low, FindingKind::PtyOff)),
            Role::Syslog | Role::SyslogPriority => {
                let is_off = !is_on || value == b"none";
                (is_off && !self.globals.has_logfile).then_some((Low, FindingKind::LogOff))
            }
            Role::RunChroot => {
                let severity = if is_star || has_open_path { High } else { Low };
                is_on.then_some((severity, FindingKind::RuleChroot))
            }
            Role::RunDirectory => is_star.then_some((Low, FindingKind::RuleDirectory)),
            Role::SecurePath => {
                let is_open = |entry: &[u8]| !entry.starts_with(b"/") || is_writable(entry);
                if !is_on {
                    Some((Medium, FindingKind::PathMissing))
                } else if value.split(|&b| b == b':').any(is_open) {
                    Some((High, FindingKind::PathOpen))
                } else {
                    None
                }
            }
            Role::Setenv => is_on.then_some((Medium, FindingKind::EnvironmentSet)),
            // Without a value it is `!timestamp_timeout`, which stands for 0.
            Role::TimestampTimeout => match settings::minutes(value) {
                Some(Minutes::Never | Minutes::Some(1440..)) => {
                    Some((Medium, FindingKind::TimestampLong))
                }
                Some(Minutes::Some(61..)) => Some((Low, FindingKind::TimestampLong)),
                _ => None,
            },
            Role::TimestampType => {
                (value == b"global").then_some((Medium, FindingKind::TimestampShared))
            }
            Role::TtyTickets => (!is_on).then_some((Medium, FindingKind::TimestampShared)),
            Role::Tries => match settings::minutes(value) {
                Some(Minutes::Some(11..)) => Some((Low, FindingKind::PasswordTries)),
                _ => None,
            },
        };
        if let Some((severity, kind)) = found {
            self.option(severity, kind, place, known.name);
        }
    }

    /// Variables that `env_keep` and `env_check` let through.
    fn kept(&mut self, value: &[u8], place: Place, scope: &Scope) {
        if secret::is_likely(value) {
            self.report
                .add(Finding::new(Medium, FindingKind::Secret).at(place));
        }
        for name in variables(value) {
            match classify(name) {
                Variable::Harmless => {}
                Variable::Unknown => self.tallies.unknown_variable.add(place),
                Variable::Weak(_) if scope.is_command => {}
                Variable::Weak(name) => {
                    self.option(Low, FindingKind::EnvironmentVariable, place, name);
                }
                Variable::Dangerous(name) => {
                    self.option(Medium, FindingKind::EnvironmentVariable, place, name);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn globals(text: &str) -> Globals {
        let mut globals = Globals::new();
        let mut cursor = Cursor::new(0, text.as_bytes());
        let mut number = 0;
        while let Some(setting) = cursor.setting() {
            number += 1;
            globals.note(number, &setting, Program::Unknown);
            if !cursor.take(b',') {
                break;
            }
        }
        assert!(cursor.is_end());
        globals
    }

    #[test]
    fn the_last_one_counts() {
        let result = globals("!authenticate, authenticate, rootpw, targetpw, !rootpw");
        assert!(result.authenticate && result.password() == Password::Target);
        assert!(globals("runas_default=bob").runas == Power::Other);
        // Ignored, since a flag has no value.
        assert!(globals("setenv, setenv=no").setenv);
        assert_eq!(globals("!use_pty, use_pty").pty, Some(true));
    }

    #[test]
    fn lists_add_up() {
        assert!(globals("env_keep+=LD_PRELOAD, env_keep+=LANG").keeps_dangerous());
        assert!(!globals("env_keep+=LD_PRELOAD, env_keep=LANG").keeps_dangerous());
        assert!(!globals("env_keep+=LD_PRELOAD, !env_keep").keeps_dangerous());
        assert!(globals("!env_reset, !env_delete").keeps_dangerous());
        assert!(!globals("!env_reset, env_delete+=A").keeps_dangerous());
        let result = globals("env_keep=A, env_keep+=B");
        let index = settings::find(b"env_keep").unwrap();
        assert!(!result.is_replaced(1, index) && !result.is_replaced(2, index));
    }
}
