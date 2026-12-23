//! Puts the lines of one type together, with all includes, as Linux-PAM does.

use crate::control::{Actions, Control};
use crate::files::{Files, Set};
use crate::finding::{Finding, FindingKind, Place, Report, Severity, Stack};
use crate::modules::{self, Behaviour, Role};
use crate::policy::Policy;
use crate::text::{Rule, Rules, Word, Words};

/// Entries of one stack, with one for each substack.
pub(crate) const MAX_ENTRIES: usize = 64;
/// Texts that are open at the same time. Linux-PAM has the same limit.
pub(crate) const MAX_DEPTH: usize = 16;

/// One line of a stack.
#[derive(Clone, Copy)]
pub(crate) struct Entry {
    pub(crate) place: Place,
    /// How many substacks are around it.
    pub(crate) level: usize,
    pub(crate) module: Option<&'static str>,
    pub(crate) actions: Actions,
    pub(crate) behaviour: Behaviour,
}

impl Entry {
    const fn new(place: Place, level: usize, role: Role, stack: Stack) -> Self {
        Self {
            place,
            level,
            module: None,
            actions: Actions::BAD,
            behaviour: Behaviour::new(role, stack),
        }
    }
}

/// The lines of one type of one service, in their order.
pub(crate) struct Entries {
    items: [Entry; MAX_ENTRIES],
    len: usize,
    /// A limit was reached, so lines are missing.
    pub(crate) is_cut: bool,
    /// Linux-PAM refuses the whole service.
    pub(crate) is_refused: bool,
}

impl Entries {
    const fn new() -> Self {
        let place = Place { file: 0, line: 1 };
        Self {
            items: [Entry::new(place, 0, Role::Fails, Stack::Auth); MAX_ENTRIES],
            len: 0,
            is_cut: false,
            is_refused: false,
        }
    }

    pub(crate) fn as_slice(&self) -> &[Entry] {
        self.items.get(..self.len).unwrap_or(&self.items)
    }

    fn push(&mut self, entry: Entry) {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = entry;
                self.len += 1;
            }
            None => self.is_cut = true,
        }
    }
}

/// A service whose stacks are judged.
#[derive(Clone, Copy)]
pub(crate) struct Service<'a> {
    pub(crate) name: &'a [u8],
    pub(crate) file: usize,
    /// First line.
    pub(crate) line: u32,
    /// The first word of its lines, only in `pam.conf`.
    pub(crate) field: Option<Word<'a>>,
}

impl Service<'_> {
    pub(crate) const fn place(&self) -> Place {
        Place {
            file: self.file,
            line: self.line,
        }
    }
}

/// The first words of a rule.
pub(crate) struct Line<'a> {
    /// `None` if the type is missing or unknown.
    pub(crate) stack: Option<Stack>,
    pub(crate) control: Control,
    /// Debian's `@include`, which stands for all types.
    pub(crate) is_debian: bool,
    /// The module or the included file.
    pub(crate) target: Option<Word<'a>>,
    pub(crate) args: Words<'a>,
}

impl<'a> Line<'a> {
    /// Reads the words after the name of the service.
    pub(crate) fn read(mut words: Words<'a>) -> Self {
        // A leading `-` only stops a message if the module is missing.
        let word = words.next().map(Word::without_dash);
        let is_debian = word.is_some_and(|word| word.is_ignoring_case("@include"));
        let stack = word.and_then(|word| {
            Stack::ALL
                .into_iter()
                .find(|stack| word.is_ignoring_case(stack.name()))
        });
        let control = if is_debian {
            Control::Include
        } else {
            Control::read(words.next())
        };
        let target = words.next();
        Self {
            stack,
            control,
            is_debian,
            target,
            args: words,
        }
    }
}

/// The words of a rule after the name of the service, or `None` if the rule belongs to
/// another service.
fn own_words<'a>(rule: &Rule<'a>, field: Option<Word<'a>>) -> Option<Words<'a>> {
    let mut words = rule.words();
    if let Some(field) = field {
        words
            .next()
            .filter(|word| word.same_ignoring_case(&field))?;
    }
    Some(words)
}

/// A text that is being read.
#[derive(Clone, Copy)]
struct Frame<'a> {
    rules: Rules<'a>,
    file: usize,
    level: usize,
    /// Included for one type. A line with an unknown type belongs to that one then,
    /// otherwise to `auth`.
    is_typed: bool,
    field: Option<Word<'a>>,
}

/// Collects the entries of one type. `opened` remembers the texts that were read.
pub(crate) fn read<'a>(
    files: &mut Files<'a>,
    service: &Service<'a>,
    stack: Stack,
    policy: &Policy,
    opened: &mut Set,
    report: &mut dyn Report,
) -> Entries {
    let mut entries = Entries::new();
    let mut frames: [Option<Frame<'a>>; MAX_DEPTH] = [None; MAX_DEPTH];
    let mut depth = 0;
    let mut next = files.open(service.file).map(|rules| Frame {
        rules,
        file: service.file,
        level: 0,
        is_typed: false,
        field: service.field,
    });
    entries.is_cut = next.is_none();

    loop {
        if let Some(frame) = next.take() {
            match frames.get_mut(depth) {
                Some(slot) => {
                    opened.insert(frame.file);
                    *slot = Some(frame);
                    depth += 1;
                }
                None => entries.is_cut = true,
            }
        }
        if entries.is_cut {
            break;
        }
        let Some(frame) = depth
            .checked_sub(1)
            .and_then(|top| frames.get_mut(top))
            .and_then(Option::as_mut)
        else {
            break;
        };
        let Some(rule) = frame.rules.next() else {
            depth -= 1;
            continue;
        };
        let frame = *frame;
        let place = Place {
            file: frame.file,
            line: rule.line,
        };
        if rule.is_open {
            depth -= 1;
            // The include that led here fails. Without one, the service does.
            match depth
                .checked_sub(1)
                .and_then(|top| frames.get(top))
                .and_then(Option::as_ref)
            {
                Some(outer) => entries.push(Entry::new(place, outer.level, Role::Fails, stack)),
                None => entries.is_refused = true,
            }
            continue;
        }

        let Some(words) = own_words(&rule, frame.field) else {
            continue;
        };
        let line = Line::read(words);
        let default = if frame.is_typed { stack } else { Stack::Auth };
        if !line.is_debian && line.stack.unwrap_or(default) != stack {
            continue;
        }
        let is_substack = matches!(line.control, Control::Substack);
        if !is_substack && !matches!(line.control, Control::Include) {
            let mut entry = Entry::new(place, frame.level, Role::Fails, stack);
            entry.actions = line.control.actions();
            if let (Some(word), Some(_)) = (line.target, line.stack) {
                let (found, _) = modules::find(&word);
                entry.module = found.name();
                entry.behaviour = modules::behaviour(found, stack, line.args, policy);
            }
            entries.push(entry);
            continue;
        }

        if is_substack {
            entries.push(Entry::new(place, frame.level, Role::Marker, stack));
        }
        let file = line.target.and_then(|word| files.included(&word));
        let is_in_cycle = frames
            .iter()
            .take(depth)
            .flatten()
            .any(|frame| Some(frame.file) == file);
        match file {
            Some(_) if is_in_cycle => {
                report.add(Finding::new(Severity::High, FindingKind::IncludeCycle).at(place));
                entries.push(Entry::new(place, frame.level, Role::Fails, stack));
            }
            Some(file) => {
                next = files.open(file).map(|rules| Frame {
                    rules,
                    file,
                    level: frame.level + usize::from(is_substack),
                    is_typed: frame.is_typed || !line.is_debian,
                    field: None,
                });
                entries.is_cut |= next.is_none();
            }
            None => {
                let is_unseen =
                    line.target.is_some() && (!policy.has_all_files() || files.has_unread());
                let role = if is_unseen { Role::Gap } else { Role::Fails };
                entries.push(Entry::new(place, frame.level, role, stack));
            }
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Findings;
    use crate::policy::File;
    use std::string::String;
    use std::vec::Vec;

    /// Entries as `file:line/level name`.
    fn list(texts: &[(&str, &str)], stack: Stack, policy: Policy) -> (Vec<String>, Entries) {
        let files: Vec<File<'_>> = texts
            .iter()
            .map(|(path, text)| File::new(path, text.as_bytes()))
            .collect();
        let mut files = Files::new(&files);
        let service = Service {
            name: b"a",
            file: 0,
            line: 1,
            field: None,
        };
        let mut findings = Findings::<8>::new();
        let mut opened = Set::default();
        let entries = read(
            &mut files,
            &service,
            stack,
            &policy,
            &mut opened,
            &mut findings,
        );
        let list = entries
            .as_slice()
            .iter()
            .map(|entry| {
                let name = match entry.behaviour.role {
                    Role::Marker => "marker",
                    Role::Gap => "gap",
                    Role::Fails => "fails",
                    _ => entry.module.unwrap_or("?"),
                };
                let place = entry.place;
                std::format!("{}:{}/{} {name}", place.file, place.line, entry.level)
            })
            .collect();
        (list, entries)
    }

    const FIRST: &str = "auth required pam_env.so
auth substack b
auth include b
-auth optional pam_vendor.so
@include c
account required pam_unix.so
";
    const SECOND: &str = "auth required pam_unix.so
account required pam_time.so
autth required pam_unix.so
";
    const THIRD: &str = "auth required pam_deny.so
account required pam_deny.so
autth required pam_unix.so
";

    #[test]
    fn includes() {
        let texts = [
            ("/etc/pam.d/a", FIRST),
            ("/etc/pam.d/b", SECOND),
            ("/etc/pam.d/c", THIRD),
        ];
        let (auth, _) = list(&texts, Stack::Auth, Policy::new());
        assert_eq!(
            auth,
            [
                "0:1/0 pam_env",
                "0:2/0 marker",
                "1:1/1 pam_unix",
                "1:3/1 fails",
                "1:1/0 pam_unix",
                "1:3/0 fails",
                "0:4/0 ?",
                "2:1/0 pam_deny",
                "2:3/0 fails",
            ]
        );
        // An unknown type in a file for all types belongs to `auth` only.
        let (account, _) = list(&texts, Stack::Account, Policy::new());
        assert_eq!(account, ["2:2/0 pam_deny", "0:6/0 pam_unix"]);
        let (session, _) = list(&texts, Stack::Session, Policy::new());
        assert_eq!(session, [""; 0]);
    }

    #[test]
    fn unseen_and_missing_texts() {
        let texts = [("/etc/pam.d/a", "auth substack b\nauth include\n")];
        let (seen, _) = list(&texts, Stack::Auth, Policy::new());
        assert_eq!(seen, ["0:1/0 marker", "0:1/0 gap", "0:2/0 fails"]);
        let (all, _) = list(&texts, Stack::Auth, Policy::new().with_all_files());
        assert_eq!(all, ["0:1/0 marker", "0:1/0 fails", "0:2/0 fails"]);
    }

    #[test]
    fn cycles_end() {
        let texts = [
            ("/etc/pam.d/a", "auth include b\nauth required pam_deny.so\n"),
            ("/etc/pam.d/b", "auth required pam_env.so\nauth include a\n"),
        ];
        let (entries, _) = list(&texts, Stack::Auth, Policy::new());
        assert_eq!(entries, ["1:1/0 pam_env", "1:2/0 fails", "0:2/0 pam_deny"]);
    }

    #[test]
    fn open_ends() {
        let texts = [
            ("/etc/pam.d/a", "auth substack b\nauth required pam_deny.so\n"),
            ("/etc/pam.d/b", "auth required pam_env.so\nauth \\\n"),
        ];
        let (inner, entries) = list(&texts, Stack::Auth, Policy::new());
        assert_eq!(
            inner,
            ["0:1/0 marker", "1:1/1 pam_env", "1:2/0 fails", "0:2/0 pam_deny"]
        );
        assert!(!entries.is_refused);
        assert!(list(&texts[1..], Stack::Auth, Policy::new()).1.is_refused);
    }

    #[test]
    fn limit_of_entries() {
        let line = "auth required pam_env.so\n";
        let full = line.repeat(MAX_ENTRIES);
        let texts = [("/etc/pam.d/a", full.as_str())];
        let (_, entries) = list(&texts, Stack::Auth, Policy::new());
        assert_eq!((entries.len, entries.is_cut), (MAX_ENTRIES, false));
        let more = line.repeat(MAX_ENTRIES + 1);
        let texts = [("/etc/pam.d/a", more.as_str())];
        let (_, entries) = list(&texts, Stack::Auth, Policy::new());
        assert!(entries.is_cut);
    }
}
