//! How serious a right is, depending on who has it. The same for sudo and doas.

use crate::finding::Severity::{High, Info, Low, Medium};
use crate::finding::{Finding, FindingKind, Report, Severity, Tally};
use crate::policy::Policy;
use crate::programs::Right;

/// Whether this names root: `root`, or `#` with a number that is 0.
pub(crate) fn is_root(name: impl Iterator<Item = u8> + Clone) -> bool {
    let mut digits = name.clone();
    name.eq(b"root".iter().copied())
        || digits.next() == Some(b'#')
            && digits.next() == Some(b'0')
            && digits.all(|b| b == b'0')
}

/// Who may use a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Subject {
    /// Has every right already.
    Root,
    /// Only names from the policy.
    Administrators,
    Some,
    Everyone,
}

/// Collects the names of a rule.
#[derive(Clone, Copy, Default)]
pub(crate) struct Subjects {
    has_root: bool,
    has_administrator: bool,
    has_other: bool,
    is_everyone: bool,
}

impl Subjects {
    pub(crate) fn add_everyone(&mut self) {
        self.is_everyone = true;
    }

    /// Adds a name as sudo writes it, with `%` in front of a group.
    pub(crate) fn add(&mut self, name: impl Iterator<Item = u8> + Clone, policy: &Policy<'_>) {
        let is = |text: &str| name.clone().eq(text.bytes());
        let is_group = |group: &str| {
            name.clone()
                .eq(b"%".iter().copied().chain(group.bytes()))
        };
        if is_root(name.clone()) {
            self.has_root = true;
        } else if ["everyone", "users"].into_iter().any(is_group)
            || policy.shared_groups.iter().any(|group| is_group(group))
        {
            self.is_everyone = true;
        } else if policy.administrators.iter().any(|text| is(text)) {
            self.has_administrator = true;
        } else {
            self.has_other = true;
        }
    }

    pub(crate) const fn result(self) -> Subject {
        if self.is_everyone {
            Subject::Everyone
        } else if self.has_other {
            Subject::Some
        } else if self.has_administrator {
            Subject::Administrators
        } else if self.has_root {
            Subject::Root
        } else {
            // Nobody that is clear.
            Subject::Some
        }
    }
}

/// As whom the command runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Power {
    Root,
    /// Another user or group, whose rights are not known.
    Other,
    /// The user himself.
    Own,
}

/// Which password is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Password {
    Missing,
    Own,
    /// That of root or of the target user.
    Target,
}

#[derive(Clone, Copy)]
pub(crate) struct Grant {
    pub(crate) subject: Subject,
    pub(crate) power: Power,
    pub(crate) password: Password,
}

const fn lower(severity: Severity) -> Severity {
    match severity {
        High => Medium,
        Medium => Low,
        Low | Info => Info,
    }
}

impl Grant {
    /// Severity of full rights. `None` if the rule gives nothing new.
    pub(crate) const fn full(self) -> Option<Severity> {
        if matches!(self.subject, Subject::Root) || matches!(self.power, Power::Own) {
            return None;
        }
        let severity = match (self.subject, self.password) {
            (_, Password::Missing) | (Subject::Everyone, Password::Own) => High,
            (Subject::Administrators, _) => Info,
            (_, Password::Target) => Low,
            (_, Password::Own) => Medium,
        };
        Some(match self.power {
            Power::Other => lower(severity),
            Power::Root | Power::Own => severity,
        })
    }

    /// The finding for a command. `None` also for an unknown one, which the caller
    /// counts.
    pub(crate) fn finding(self, right: Right) -> Option<Finding> {
        let full = self.full()?;
        let finding = match right {
            Right::Nothing | Right::Unknown => return None,
            Right::Review(name) => {
                Finding::new(full.min(Low), FindingKind::CommandReview).option(name)
            }
            Right::Reads(name) => Finding::new(lower(full), FindingKind::CommandReads).option(name),
            Right::NotJudged => Finding::new(lower(full), FindingKind::CommandNotJudged),
            Right::Directory => Finding::new(full, FindingKind::CommandDirectory),
            Right::Writable => Finding::new(full, FindingKind::CommandWritable),
            Right::Edit => Finding::new(full, FindingKind::EditFull),
            Right::EditVersion => Finding::new(full, FindingKind::EditVersion),
            Right::Program(name) => {
                let kind = if self.password == Password::Missing {
                    FindingKind::CommandFullNoPassword
                } else {
                    FindingKind::CommandFull
                };
                Finding::new(full, kind).option(name)
            }
            Right::Everything => {
                let kind = if self.subject == Subject::Everyone {
                    FindingKind::AllEveryone
                } else if self.password == Password::Missing {
                    FindingKind::AllNoPassword
                } else {
                    FindingKind::AllPassword
                };
                Finding::new(full, kind)
            }
        };
        Some(finding)
    }
}

/// What is reported once for all texts.
pub(crate) struct Tallies {
    pub(crate) syntax: Tally,
    pub(crate) relative: Tally,
    pub(crate) limit: Tally,
    pub(crate) not_supported: Tally,
    pub(crate) undefined: Tally,
    pub(crate) unknown_command: Tally,
    pub(crate) unknown_option: Tally,
    pub(crate) value: Tally,
    pub(crate) unknown_variable: Tally,
}

impl Tallies {
    pub(crate) const fn new() -> Self {
        Self {
            syntax: Tally::NONE,
            relative: Tally::NONE,
            limit: Tally::NONE,
            not_supported: Tally::NONE,
            undefined: Tally::NONE,
            unknown_command: Tally::NONE,
            unknown_option: Tally::NONE,
            value: Tally::NONE,
            unknown_variable: Tally::NONE,
        }
    }

    pub(crate) fn report(&self, report: &mut dyn Report) {
        for (tally, severity, kind) in [
            (self.syntax, High, FindingKind::Syntax),
            (self.relative, High, FindingKind::CommandRelative),
            (self.limit, High, FindingKind::LimitReached),
            (self.not_supported, Medium, FindingKind::NotSupported),
            (self.undefined, Medium, FindingKind::AliasUndefined),
            (self.unknown_command, Low, FindingKind::CommandUnknown),
            (self.unknown_option, Medium, FindingKind::DefaultUnknown),
            (self.value, Medium, FindingKind::DefaultValue),
            (self.unknown_variable, Info, FindingKind::EnvironmentUnknown),
        ] {
            tally.report(severity, kind, report);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Program;

    #[test]
    fn severities() {
        let full = |subject, power, password| {
            Grant {
                subject,
                power,
                password,
            }
            .full()
        };
        use Password::{Missing, Own, Target};
        for (subject, power, password, severity) in [
            (Subject::Root, Power::Root, Missing, None),
            (Subject::Some, Power::Own, Missing, None),
            (Subject::Some, Power::Root, Missing, Some(High)),
            (Subject::Some, Power::Root, Own, Some(Medium)),
            (Subject::Some, Power::Root, Target, Some(Low)),
            (Subject::Some, Power::Other, Missing, Some(Medium)),
            (Subject::Everyone, Power::Root, Own, Some(High)),
            (Subject::Everyone, Power::Root, Target, Some(Low)),
            (Subject::Administrators, Power::Root, Own, Some(Info)),
            (Subject::Administrators, Power::Root, Missing, Some(High)),
        ] {
            assert_eq!(
                full(subject, power, password),
                severity,
                "{subject:?} {power:?} {password:?}"
            );
        }
    }

    #[test]
    fn names() {
        let policy = Policy::new(Program::SudoRs)
            .with_administrators(&["ann", "%wheel"])
            .with_shared_groups(&["staff"]);
        let subject = |names: &[&str]| {
            let mut subjects = Subjects::default();
            for name in names {
                subjects.add(name.bytes(), &policy);
            }
            subjects.result()
        };
        assert_eq!(subject(&["root", "#0", "#00"]), Subject::Root);
        assert_eq!(subject(&["#"]), Subject::Some);
        assert_eq!(subject(&["#01"]), Subject::Some);
        assert_eq!(subject(&["root", "ann", "%wheel"]), Subject::Administrators);
        assert_eq!(subject(&["ann", "wheel"]), Subject::Some);
        assert_eq!(subject(&["bob", "%staff"]), Subject::Everyone);
        assert_eq!(subject(&["%users"]), Subject::Everyone);
        assert_eq!(subject(&["users"]), Subject::Some);
        assert_eq!(subject(&[]), Subject::Some);
    }
}
