//! Texts of secrets files. Only a rating leaves this module.

use core::fmt;

use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::policy::Policy;
use crate::reader::{read, Module, Visitor};
use crate::settings::Key;
use crate::text::Text;
use crate::users::{has_group, lets_in};
use crate::{is_unreadable, part_in_reach};

/// How many entries are compared with the rules for users.
const MAX_ENTRIES: usize = 64;

/// Longest password that is searched for the user name.
const MAX_SEARCHED_LEN: usize = 256;

/// Passwords that many people use, that say what they are for, or that stand in
/// examples.
const EXAMPLES: [&[u8]; 28] = [
    b"1234",
    b"12345",
    b"123456",
    b"12345678",
    b"123456789",
    b"admin",
    b"backup",
    b"backupuser",
    b"changeit",
    b"changeme",
    b"default",
    b"guest",
    b"herpass",
    b"letmein",
    b"mypass",
    b"mypassword",
    b"pass",
    b"passwd",
    b"password",
    b"password1",
    b"password123",
    b"qwerty",
    b"root",
    b"rsync",
    b"rsyncd",
    b"secret",
    b"test",
    b"yourpassword",
];

/// The text of one secrets file of the device.
///
/// `Debug` shows neither the path nor the text.
#[derive(Clone, Copy)]
pub struct SecretsText<'a> {
    path: &'a str,
    text: &'a [u8],
}

impl<'a> SecretsText<'a> {
    /// `path` is the value of `secrets file` as it stands in the configuration.
    #[must_use]
    pub const fn new(path: &'a str, text: &'a [u8]) -> Self {
        Self { path, text }
    }

    pub(crate) fn is_at(&self, path: Text<'_>) -> bool {
        path.is(self.path)
    }

    /// Whether the text has a line for this name. `None` if it cannot be read.
    pub(crate) fn has_user(&self, name: Text<'_>) -> Option<bool> {
        if is_unreadable(self.text) {
            return None;
        }
        Some(entries(self.text).any(|entry| {
            entry
                .name
                .is_some_and(|given| Text::new(given).same(name))
        }))
    }
}

impl fmt::Debug for SecretsText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretsText").finish_non_exhaustive()
    }
}

/// A line that is neither empty nor a comment.
struct Entry<'a> {
    line: u32,
    /// `None` if there is no name or no colon.
    name: Option<&'a [u8]>,
    password: &'a [u8],
}

/// The lines of a text of at most `MAX_TEXT_LEN` bytes.
fn entries(text: &[u8]) -> impl Iterator<Item = Entry<'_>> {
    part_in_reach(text)
        .split(|byte| *byte == b'\n')
        .zip(1_u32..)
        .filter_map(|(raw, line)| {
            let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
            if raw.first() == Some(&b'#') || raw.iter().all(u8::is_ascii_whitespace) {
                return None;
            }
            let colon = raw.iter().position(|byte| *byte == b':');
            let (name, password) = colon
                .and_then(|colon| {
                    Some((raw.get(..colon)?, raw.get(colon.saturating_add(1)..)?))
                })
                .unwrap_or_default();
            Some(Entry {
                line,
                name: (!name.is_empty()).then_some(name),
                password,
            })
        })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Rating {
    Example,
    Weak,
    /// None of the simple rules applies. This does not make it a good password.
    NoRemark,
}

fn rate(name: &[u8], password: &[u8]) -> Rating {
    let is_example = |example: &&[u8]| example.eq_ignore_ascii_case(password);
    if password.is_empty() || EXAMPLES.iter().any(is_example) {
        return Rating::Example;
    }
    let only_digits = password.iter().all(u8::is_ascii_digit);
    let is_short = password.len() < 12 || (only_digits && password.len() < 20);
    if is_short || has_few_values(password) || has_name(name, password) {
        Rating::Weak
    } else {
        Rating::NoRemark
    }
}

/// Whether there are fewer than five different characters.
fn has_few_values(password: &[u8]) -> bool {
    let mut seen = [false; 256];
    for byte in password {
        if let Some(value) = seen.get_mut(usize::from(byte.to_ascii_lowercase())) {
            *value = true;
        }
    }
    seen.iter().filter(|value| **value).count() < 5
}

fn has_name(name: &[u8], password: &[u8]) -> bool {
    name.len() >= 3
        && password.len() <= MAX_SEARCHED_LEN
        && password
            .windows(name.len())
            .any(|part| part.eq_ignore_ascii_case(name))
}

/// Which entries of one secrets file the modules use.
struct Uses<'a> {
    secrets: &'a SecretsText<'a>,
    is_named: bool,
    used: [bool; MAX_ENTRIES],
}

impl<'c> Visitor<'c> for Uses<'_> {
    fn module(&mut self, module: &Module<'c>) {
        let settings = &module.settings;
        let Some(users) = settings.text(Key::AuthUsers) else {
            return;
        };
        if !settings
            .text(Key::SecretsFile)
            .is_some_and(|path| self.secrets.is_at(path))
        {
            return;
        }
        self.is_named = true;
        for (entry, used) in entries(self.secrets.text).zip(&mut self.used) {
            if *used {
                continue;
            }
            let name = Text::new(entry.name.unwrap_or_default());
            let is_used = if name.first() == Some(b'@') {
                has_group(users, name.without_first())
            } else {
                lets_in(users, name)
            };
            *used = is_used.unwrap_or(true);
        }
    }
}

/// Judges the texts of the secrets files. `config` is the part of the
/// configuration that is judged, or `None` if it cannot be read.
pub(crate) fn judge(
    config: Option<&[u8]>,
    secrets: &[SecretsText<'_>],
    policy: &Policy<'_>,
    report: &mut impl Report,
) {
    for (file, number) in secrets.iter().zip(1_u32..) {
        let mut add = |severity, kind, line: Option<u32>| {
            let mut finding = Finding::new(severity, kind).secrets(number);
            finding.line = line;
            report.add(finding);
        };
        if is_unreadable(file.text) {
            add(Severity::High, FindingKind::Encoding, None);
            continue;
        }
        if part_in_reach(file.text).len() < file.text.len() {
            add(Severity::High, FindingKind::TooLarge, None);
        }
        let mut uses = Uses {
            secrets: file,
            is_named: false,
            used: [false; MAX_ENTRIES],
        };
        if let Some(config) = config {
            read(config, policy.version(), &mut uses);
            if !uses.is_named {
                add(Severity::Low, FindingKind::SecretsUnnamed, None);
            }
        }
        let has_returns = |(raw, _): &(&[u8], u32)| raw.last() == Some(&b'\r');
        let mut lines = part_in_reach(file.text)
            .split(|byte| *byte == b'\n')
            .zip(1_u32..);
        if let Some((_, line)) = lines.find(has_returns) {
            add(Severity::Low, FindingKind::SecretsLineUnclear, Some(line));
        }
        for (index, entry) in entries(file.text).enumerate() {
            let line = Some(entry.line);
            let Some(name) = entry.name else {
                add(Severity::Low, FindingKind::SecretsLineUnclear, line);
                continue;
            };
            match rate(name, entry.password) {
                Rating::Example => add(Severity::High, FindingKind::SecretExample, line),
                Rating::Weak => add(Severity::Medium, FindingKind::SecretWeak, line),
                Rating::NoRemark => {}
            }
            if uses.is_named && uses.used.get(index) == Some(&false) {
                add(Severity::Low, FindingKind::SecretUnused, line);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratings() {
        for (name, password, expected) in [
            (&b"ann"[..], &b""[..], Rating::Example),
            (b"ann", b"ChangeMe", Rating::Example),
            (b"ann", b"k7Fq2mXw9Lr", Rating::Weak),
            (b"ann", b"k7Fq2mXw9Lrz", Rating::NoRemark),
            (b"ann", b"1234567890123456789", Rating::Weak),
            (b"ann", b"12345678901234567890", Rating::NoRemark),
            (b"ann", b"abcdabcdabcdABCD", Rating::Weak),
            (b"ann", b"k7Fq-ANN-2mXw9Lr", Rating::Weak),
            (b"an", b"k7Fq-an-2mXw9Lrz", Rating::NoRemark),
        ] {
            assert_eq!(rate(name, password), expected);
        }
    }

    #[test]
    fn examples_are_small_letters_once() {
        for (index, example) in EXAMPLES.iter().enumerate() {
            assert!(!example.iter().any(u8::is_ascii_uppercase));
            assert!(!EXAMPLES.iter().skip(index + 1).any(|other| other == example));
        }
    }

    #[test]
    fn lines_of_a_file() {
        let text = b"# a:b\n\nann:x:y\r\n #c\n:z\n@staff:q";
        let mut entries = entries(text);
        let first = entries.next().map(|entry| (entry.line, entry.name, entry.password));
        assert_eq!(first, Some((3, Some(&b"ann"[..]), &b"x:y"[..])));
        let rest = [(); 4].map(|()| entries.next().map(|entry| (entry.line, entry.name.is_some())));
        assert_eq!(rest, [Some((4, false)), Some((5, false)), Some((6, true)), None]);
    }

    #[test]
    fn users_of_a_file() {
        let file = SecretsText::new("/etc/x", b"ann:1\n@staff:2\n");
        assert_eq!(file.has_user(Text::new(b"ann")), Some(true));
        assert_eq!(file.has_user(Text::new(b"bob")), Some(false));
        assert!(file.is_at(Text::new(b"/etc/x")));
        assert_eq!(SecretsText::new("", b"a\0").has_user(Text::new(b"a")), None);
    }
}
