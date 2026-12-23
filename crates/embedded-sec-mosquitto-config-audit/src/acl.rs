//! Reads the ACL file line by line.

use crate::config::Clients;
use crate::finding::{Finding, FindingKind, Findings, Location, Severity, Source};
use crate::listener::Answer;
use crate::text::{
    is_all_wildcards, is_valid_filter, levels, starts_with_level, trim, trim_end, word, Lines,
};
use crate::Version;

const BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";

/// For whom a rule is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subject {
    /// Clients without a user name.
    Nameless,
    /// One user name.
    User,
    /// Everybody, by a `pattern`.
    Everybody,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
    ReadWrite,
    Deny,
}

struct Reader<'f, const N: usize> {
    version: Version,
    clients: Clients,
    findings: &'f mut Findings<N>,
    /// For whom `topic` rules are.
    section: Subject,
    has_rule: bool,
    /// The first unused rule for clients without a name, and the number of them.
    unused: Option<(Location, u32)>,
}

/// Audits the text of the ACL file.
pub(crate) fn audit<const N: usize>(
    text: &[u8],
    version: Version,
    clients: Clients,
    findings: &mut Findings<N>,
) {
    let mut reader = Reader {
        version,
        clients,
        findings,
        section: Subject::Nameless,
        has_rule: false,
        unused: None,
    };
    let content = if let Some(rest) = text.strip_prefix(BYTE_ORDER_MARK) {
        let place = Location::new(Source::Acl, 1);
        reader.report(Severity::Medium, FindingKind::ByteOrderMark, place);
        rest
    } else {
        text
    };
    let mut is_complete = true;
    for (number, line) in Lines::new(content) {
        let place = Location::new(Source::Acl, number);
        if line.contains(&0) {
            reader.report(Severity::High, FindingKind::NulByte, place);
            is_complete = false;
            break;
        }
        reader.line(trim_end(line), place);
    }
    if let Some((place, count)) = reader.unused {
        let finding = Finding::new(Severity::Info, FindingKind::AclAnonymousUnused, place);
        reader.findings.push(finding.counted(count));
    }
    if is_complete && !reader.has_rule {
        reader.report(Severity::Medium, FindingKind::AclEmpty, Location::ACL);
    }
}

impl<const N: usize> Reader<'_, N> {
    fn report(&mut self, severity: Severity, kind: FindingKind, place: Location) {
        self.findings.report(severity, kind, place);
    }

    /// Reads a line without the blanks at its end.
    fn line(&mut self, line: &[u8], place: Location) {
        if line.starts_with(b"#") {
            return;
        }
        let Some((keyword, rest)) = word(line) else {
            return;
        };
        let kind = match keyword {
            b"topic" => return self.rule(self.section, rest, place),
            b"pattern" => return self.rule(Subject::Everybody, rest, place),
            b"user" if !trim(rest).is_empty() => {
                self.section = Subject::User;
                return;
            }
            _ if keyword.starts_with(b"#") => FindingKind::CommentIndented,
            _ if keyword.contains(&b'\t') => FindingKind::TabInWord,
            _ => FindingKind::AclLineInvalid,
        };
        self.report(Severity::Medium, kind, place);
    }

    fn rule(&mut self, subject: Subject, rest: &[u8], place: Location) {
        let Some((first, after)) = word(rest) else {
            return self.report(Severity::Medium, FindingKind::AclLineInvalid, place);
        };
        let topic = trim(after);
        // A single word is the topic, whatever it says.
        let is_single = topic.is_empty();
        let (access, topic) = if is_single {
            (Some(Access::ReadWrite), first)
        } else {
            (access_of(first), topic)
        };
        let Some(access) = access.filter(|_| is_valid_filter(topic)) else {
            return self.report(Severity::Medium, FindingKind::AclLineInvalid, place);
        };
        if access == Access::Deny {
            let severity = match self.version {
                Version::V1_6 => Severity::Medium,
                Version::Unknown => Severity::Info,
                Version::V2_0 | Version::V2_1 => return self.deny(subject, place),
            };
            let finding = Finding::new(severity, FindingKind::OptionVersion, place);
            self.findings.push(finding.about("deny"));
            if self.version == Version::V1_6 {
                return;
            }
            return self.deny(subject, place);
        }
        self.has_rule = true;
        if is_single && access_of(topic).is_some() {
            self.report(Severity::Medium, FindingKind::AclAccessWord, place);
        }
        self.allow(subject, access != Access::Read, topic, place);
    }

    fn deny(&mut self, subject: Subject, place: Location) {
        self.has_rule = true;
        if subject == Subject::Everybody {
            self.report(Severity::Low, FindingKind::AclPatternDeny, place);
        }
    }

    /// Judges a rule that allows something.
    fn allow(&mut self, subject: Subject, is_write: bool, topic: &[u8], place: Location) {
        if subject == Subject::Nameless && self.clients.anonymous == Answer::No {
            let (first, count) = self.unused.unwrap_or((place, 0));
            self.unused = Some((first, count.saturating_add(1)));
            return;
        }
        let by_access = |write, read| if is_write { write } else { read };
        let is_user = subject == Subject::User;

        let is_control = starts_with_level(topic, b"$CONTROL");
        let is_everything = is_all_wildcards(topic);
        if is_control && is_write {
            let severity = if is_user {
                Severity::Low
            } else {
                Severity::Medium
            };
            self.report(severity, FindingKind::AclControl, place);
        }
        if starts_with_level(topic, b"$SYS") && is_write {
            self.report(Severity::Info, FindingKind::AclSys, place);
        }
        if is_everything {
            let severity = if is_user {
                by_access(Severity::Low, Severity::Info)
            } else {
                by_access(Severity::Medium, Severity::Low)
            };
            self.report(severity, FindingKind::AclAllTopics, place);
        }
        let narrow = by_access(Severity::Low, Severity::Info);
        match subject {
            Subject::User => {}
            Subject::Nameless if is_everything => {}
            Subject::Nameless => self.report(narrow, FindingKind::AclAnonymous, place),
            Subject::Everybody => {
                let has_name = contains(topic, b"%u");
                let has_id = contains(topic, b"%c");
                if !has_name && !has_id {
                    if !is_everything {
                        self.report(narrow, FindingKind::AclPatternFixed, place);
                    }
                    return;
                }
                let is_partial = levels(topic).any(|level| {
                    level != b"%u"
                        && level != b"%c"
                        && (contains(level, b"%u") || contains(level, b"%c"))
                });
                if is_partial && matches!(self.version, Version::V2_1 | Version::Unknown) {
                    self.report(Severity::Medium, FindingKind::AclPlaceholder, place);
                }
                if has_id && !has_name && !self.clients.id_is_name {
                    self.report(Severity::Low, FindingKind::AclClientId, place);
                }
            }
        }
    }
}

fn access_of(word: &[u8]) -> Option<Access> {
    match word {
        b"read" => Some(Access::Read),
        b"write" => Some(Access::Write),
        b"readwrite" => Some(Access::ReadWrite),
        b"deny" => Some(Access::Deny),
        _ => None,
    }
}

fn contains(text: &[u8], pair: &[u8; 2]) -> bool {
    text.windows(2).any(|window| window == pair)
}
