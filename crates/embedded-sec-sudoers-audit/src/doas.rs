//! `doas.conf`, read as OpenDoas 6.8.2 does.

use crate::finding::Severity::{self, Low, Medium};
use crate::finding::{Finding, FindingKind, Place, Report};
use crate::judge::{Grant, Password, Power, Subject, Subjects, Tallies};
use crate::policy::Policy;
use crate::programs::{assess, Invocation, Right};
use crate::secret;
use crate::sudoers::characters;
use crate::text::{is_utf16, Buffer, Shape};
use crate::variables::{classify, Variable};

/// Longest word that doas accepts.
const MAX_WORD: usize = 1023;
/// Rules with `deny` that are compared with later ones.
const MAX_REFUSED: usize = 32;

const KEYWORDS: [&str; 10] = [
    "args", "as", "cmd", "deny", "keepenv", "nolog", "nopass", "permit", "persist", "setenv",
];

/// A word with its quotes and escapes. No `Debug`, since it holds text from the input.
#[derive(Clone, Copy)]
struct Word<'a> {
    raw: &'a [u8],
    /// Whether it has a quote or goes on in the next line. Then it is no keyword.
    /// Another escape changes nothing about that.
    is_name: bool,
}

impl<'a> Word<'a> {
    fn bytes(self) -> Bytes<'a> {
        Bytes(self.raw)
    }

    fn is(self, text: &str) -> bool {
        self.bytes().eq(text.bytes())
    }

    fn keyword(self) -> Option<&'static str> {
        if self.is_name {
            return None;
        }
        KEYWORDS.into_iter().find(|keyword| self.is(keyword))
    }

    fn is_root(self) -> bool {
        // The user ID can have leading zeros.
        self.is("root") || self.bytes().next().is_some() && self.bytes().all(|b| b == b'0')
    }

    fn is_same(self, other: Word<'_>) -> bool {
        self.bytes().eq(other.bytes())
    }
}

#[derive(Clone)]
struct Bytes<'a>(&'a [u8]);

impl Iterator for Bytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        loop {
            let (byte, rest) = match self.0 {
                [b'"', rest @ ..] | [b'\\', b'\n', rest @ ..] => {
                    self.0 = rest;
                    continue;
                }
                [b'\\', byte, rest @ ..] | [byte, rest @ ..] => (*byte, rest),
                [] => return None,
            };
            self.0 = rest;
            return Some(byte);
        }
    }
}

enum Token<'a> {
    Word(Word<'a>),
    /// `{`
    Open,
    /// `}`
    Close,
    /// End of the line or of the text.
    End,
}

/// The text has a part that doas does not accept.
struct Fault;

#[derive(Clone, Copy)]
struct Lexer<'a> {
    rest: &'a [u8],
    line: u32,
}

impl<'a> Lexer<'a> {
    fn skip(&mut self, count: usize) {
        self.rest = self.rest.get(count..).unwrap_or_default();
    }

    /// Goes behind the next line feed. `false` if there is none.
    fn skip_line(&mut self) -> bool {
        match self.rest.iter().position(|&b| b == b'\n') {
            Some(end) => {
                self.skip(end + 1);
                self.line = self.line.saturating_add(1);
                true
            }
            None => {
                self.rest = &[];
                false
            }
        }
    }

    /// The next token. A line feed is not taken.
    fn token(&mut self) -> Result<Token<'a>, Fault> {
        loop {
            match self.rest.first() {
                Some(b' ' | b'\t') => self.skip(1),
                Some(b'{') => {
                    self.skip(1);
                    return Ok(Token::Open);
                }
                Some(b'}') => {
                    self.skip(1);
                    return Ok(Token::Close);
                }
                None | Some(b'#' | b'\n') => return Ok(Token::End),
                Some(_) => {
                    if let Some(word) = self.word()? {
                        return Ok(Token::Word(word));
                    }
                }
            }
        }
    }

    /// `None` if there are only joined lines.
    fn word(&mut self) -> Result<Option<Word<'a>>, Fault> {
        let text = self.rest;
        let mut at = 0;
        let mut length = 0_usize;
        let mut is_quoted = false;
        let mut has_quote = false;
        let mut is_joined = false;
        let mut is_wrong = false;
        loop {
            match text.get(at..).unwrap_or_default() {
                [] | [b'\n', ..] => {
                    is_wrong |= is_quoted;
                    break;
                }
                [0, ..] | [b'\\', 0, ..] | [b'\\'] => {
                    is_wrong = true;
                    at += 1;
                }
                [b'\\', b'\n', ..] => {
                    is_wrong |= is_quoted;
                    is_joined = true;
                    self.line = self.line.saturating_add(1);
                    at += 2;
                }
                [b'\\', _, ..] => {
                    length += 1;
                    at += 2;
                }
                [b'"', ..] => {
                    is_quoted = !is_quoted;
                    has_quote = true;
                    at += 1;
                }
                [b' ' | b'\t' | b'{' | b'}' | b'#', ..] if !is_quoted => break,
                _ => {
                    length += 1;
                    at += 1;
                }
            }
        }
        self.skip(at);
        if is_wrong || length > MAX_WORD {
            return Err(Fault);
        }
        let word = Word {
            raw: text.get(..at).unwrap_or_default(),
            is_name: has_quote || is_joined,
        };
        Ok((length > 0 || has_quote).then_some(word))
    }

    /// A word that is no keyword.
    fn name(&mut self) -> Result<Word<'a>, Fault> {
        match self.token()? {
            Token::Word(word) if word.keyword().is_none() => Ok(word),
            _ => Err(Fault),
        }
    }
}

impl Token<'_> {
    fn is(&self, keyword: &str) -> bool {
        matches!(self, Self::Word(word) if word.keyword() == Some(keyword))
    }
}

/// Words up to the next keyword, bracket or line end. They were read before.
#[derive(Clone, Copy)]
struct List<'a>(Lexer<'a>);

impl<'a> Iterator for List<'a> {
    type Item = Word<'a>;

    fn next(&mut self) -> Option<Word<'a>> {
        self.0.name().ok()
    }
}

/// `permit` or `deny`
#[derive(Clone, Copy)]
struct Rule<'a> {
    is_permit: bool,
    is_nopass: bool,
    is_nolog: bool,
    is_keepenv: bool,
    setenv: Option<List<'a>>,
    name: Word<'a>,
    target: Option<Word<'a>>,
    command: Option<Word<'a>>,
    args: Option<List<'a>>,
}

impl<'a> Rule<'a> {
    fn read(lexer: &mut Lexer<'a>, first: Word<'a>) -> Result<Self, Fault> {
        let is_permit = match first.keyword() {
            Some("permit") => true,
            Some("deny") => false,
            _ => return Err(Fault),
        };
        let mut is_nopass = false;
        let mut is_persist = false;
        let mut is_nolog = false;
        let mut is_keepenv = false;
        let mut setenv = None;
        let name = loop {
            let Token::Word(word) = lexer.token()? else {
                return Err(Fault);
            };
            let Some(keyword) = word.keyword() else {
                break word;
            };
            if !is_permit {
                return Err(Fault);
            }
            match keyword {
                "nopass" => is_nopass = true,
                "persist" => is_persist = true,
                "nolog" => is_nolog = true,
                "keepenv" => is_keepenv = true,
                "setenv" if setenv.is_none() => {
                    let Token::Open = lexer.token()? else {
                        return Err(Fault);
                    };
                    setenv = Some(List(*lexer));
                    loop {
                        match lexer.token()? {
                            Token::Word(word) if word.keyword().is_none() => {}
                            Token::Close => break,
                            _ => return Err(Fault),
                        }
                    }
                }
                _ => return Err(Fault),
            }
        };
        let mut rule = Self {
            is_permit,
            is_nopass,
            is_nolog,
            is_keepenv,
            setenv,
            name,
            target: None,
            command: None,
            args: None,
        };
        let mut token = lexer.token()?;
        if token.is("as") {
            rule.target = Some(lexer.name()?);
            token = lexer.token()?;
        }
        if token.is("cmd") {
            rule.command = Some(lexer.name()?);
            token = lexer.token()?;
            if token.is("args") {
                rule.args = Some(List(*lexer));
                loop {
                    token = lexer.token()?;
                    match token {
                        Token::Word(word) if word.keyword().is_none() => {}
                        _ => break,
                    }
                }
            }
        }
        if !matches!(token, Token::End) || is_nopass && is_persist {
            return Err(Fault);
        }
        Ok(rule)
    }

    fn grant(&self, policy: &Policy<'_>) -> Grant {
        let mut subjects = Subjects::default();
        if self.name.is_root() {
            subjects.add(b"root".iter().copied(), policy);
        } else {
            // Groups are written with a colon here.
            let is_group = self.name.bytes().next() == Some(b':');
            let sign = is_group.then_some(b'%');
            let rest = self.name.bytes().skip(usize::from(is_group));
            subjects.add(sign.into_iter().chain(rest), policy);
        }
        Grant {
            subject: subjects.result(),
            power: match self.target {
                Some(target) if !target.is_root() => Power::Other,
                // Without `as`, any user can be chosen.
                _ => Power::Root,
            },
            password: if self.is_nopass {
                Password::Missing
            } else {
                Password::Own
            },
        }
    }

    /// The arguments with one blank between them.
    fn arguments(&self) -> Buffer {
        let mut buffer = Buffer::new();
        for (index, word) in self.args.into_iter().flatten().enumerate() {
            if index > 0 {
                buffer.push(b' ');
            }
            buffer.push_literal(word.bytes());
        }
        buffer
    }

    fn right(&self) -> Right {
        let Some(command) = self.command else {
            return Right::Everything;
        };
        // A directory is no pattern here.
        if matches!(command.bytes().last(), None | Some(b'/')) {
            return Right::Unknown;
        }
        let shape = match self.args {
            None => Shape::Any,
            Some(list) if list.count() == 0 => Shape::Nothing,
            Some(_) => Shape::Fixed,
        };
        assess(&Invocation {
            path: Buffer::literal(command.bytes()),
            args: self.arguments(),
            shape,
        })
    }

    /// Whether this rule can allow what the other one refuses.
    fn can_allow(&self, refused: &Rule<'_>) -> bool {
        let is_group = |word: Word<'_>| word.bytes().next() == Some(b':');
        let is_number = |word: Word<'_>| word.bytes().all(|b| b.is_ascii_digit());
        let is_open = |word: Word<'_>| is_group(word) || is_number(word);
        let is_other_user =
            !is_open(self.name) && !is_open(refused.name) && !self.name.is_same(refused.name);
        if is_other_user {
            return false;
        }
        match (self.command, refused.command) {
            (None, _) | (_, None) => true,
            (Some(own), Some(other)) => {
                let is_same_args = match (self.args, refused.args) {
                    (None, _) => true,
                    (Some(_), None) => false,
                    (Some(own), Some(other)) => {
                        own.flat_map(Word::bytes).eq(other.flat_map(Word::bytes))
                    }
                };
                own.is_same(other) && is_same_args
            }
        }
    }

    /// Whether a word has a character that is a wildcard elsewhere.
    fn has_wildcard(&self) -> bool {
        let is_wildcard = |b: u8| matches!(b, b'*' | b'?' | b'[');
        self.command
            .into_iter()
            .chain(self.args.into_iter().flatten())
            .any(|word| word.bytes().any(is_wildcard))
    }
}

struct Audit<'a, 'r> {
    policy: &'r Policy<'r>,
    report: &'r mut dyn Report,
    tallies: Tallies,
    refused: [Option<(Rule<'a>, Place)>; MAX_REFUSED],
}

pub(crate) fn audit(text: &[u8], policy: &Policy<'_>, report: &mut dyn Report) {
    characters(core::iter::once(text), report);
    if is_utf16(text) {
        return;
    }
    let mut audit = Audit {
        policy,
        report,
        tallies: Tallies::new(),
        refused: [None; MAX_REFUSED],
    };
    let mut lexer = Lexer {
        rest: text,
        line: 1,
    };
    let mut has_rule = false;
    while !lexer.rest.is_empty() {
        let place = Place {
            file: 0,
            line: lexer.line,
        };
        let rule = match lexer.token() {
            Ok(Token::End) => {
                lexer.skip_line();
                continue;
            }
            Ok(Token::Word(first)) => Rule::read(&mut lexer, first),
            Ok(Token::Open | Token::Close) | Err(Fault) => Err(Fault),
        };
        has_rule = true;
        let has_line_feed = lexer.skip_line();
        // The grammar of doas wants a line feed behind every rule, also the last one.
        if rule.is_err() || !has_line_feed {
            audit.tallies.syntax.add(place);
        }
        match rule {
            Ok(rule) if rule.is_permit => audit.permit(&rule, place),
            Ok(rule) => audit.deny(&rule, place),
            Err(Fault) => {}
        }
    }
    if !has_rule {
        audit
            .report
            .add(Finding::new(Low, FindingKind::NoEntries));
    }
    audit.tallies.report(audit.report);
}

impl<'a> Audit<'a, '_> {
    fn deny(&mut self, rule: &Rule<'a>, place: Place) {
        if rule.grant(self.policy).subject == Subject::Root {
            return;
        }
        self.spelling(rule, place);
        if rule.command.is_some() {
            self.report
                .add(Finding::new(Medium, FindingKind::Refusal).at(place));
        }
        match self.refused.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => *slot = Some((*rule, place)),
            None => self.tallies.limit.add(place),
        }
    }

    /// Commands that fit less often than they seem to.
    fn spelling(&mut self, rule: &Rule<'a>, place: Place) {
        if rule.has_wildcard() {
            self.report
                .add(Finding::new(Medium, FindingKind::DoasWildcard).at(place));
        }
        let is_relative = rule
            .command
            .is_some_and(|command| command.bytes().next() != Some(b'/'));
        if is_relative {
            self.report
                .add(Finding::new(Low, FindingKind::DoasRelative).at(place));
        }
    }

    fn permit(&mut self, rule: &Rule<'a>, place: Place) {
        for slot in &mut self.refused {
            let is_cancelled = slot
                .as_ref()
                .is_some_and(|(refused, _)| rule.can_allow(refused));
            if !is_cancelled {
                continue;
            }
            // Its place can be used again.
            if let Some((_, first)) = slot.take() {
                self.report.add(
                    Finding::new(Medium, FindingKind::RefusalCancelled)
                        .at(first)
                        .related(Some(place)),
                );
            }
        }
        if secret::is_likely(rule.arguments().text()) {
            self.report
                .add(Finding::new(Medium, FindingKind::Secret).at(place));
        }
        let grant = rule.grant(self.policy);
        let Some(full) = grant.full() else {
            return;
        };
        self.spelling(rule, place);
        let right = rule.right();
        if right == Right::Unknown {
            self.tallies.unknown_command.add(place);
        }
        if let Some(finding) = grant.finding(right) {
            self.report.add(finding.at(place));
        }
        if grant.subject == Subject::Everyone && right != Right::Everything {
            self.report
                .add(Finding::new(Low, FindingKind::Everyone).at(place));
        }
        // Full rights do not become more by a variable.
        let (severity, kind) = if right.is_full() {
            (Low, FindingKind::DoasEnvironment)
        } else {
            (full, FindingKind::RuleEnvironment)
        };
        if rule.is_keepenv {
            self.report
                .add(Finding::new(severity, kind).at(place).option("keepenv"));
        }
        for entry in rule.setenv.into_iter().flatten() {
            self.variable(entry, place, severity, kind);
        }
        if rule.is_nolog {
            self.report
                .add(Finding::new(Low, FindingKind::DoasNoLog).at(place));
        }
    }

    /// One entry of `setenv`: `NAME` and `NAME=$OTHER` come from the user, `NAME=value`
    /// is fixed, `-NAME` removes.
    fn variable(
        &mut self,
        entry: Word<'a>,
        place: Place,
        severity: Severity,
        kind: FindingKind,
    ) {
        let buffer = Buffer::pattern(entry.bytes());
        let text = buffer.text();
        if secret::is_likely(text) {
            self.report
                .add(Finding::new(Medium, FindingKind::Secret).at(place));
        }
        let mut parts = text.splitn(2, |&b| b == b'=');
        let name = parts.next().unwrap_or_default();
        let is_fixed = parts.next().is_some_and(|value| !value.starts_with(b"$"));
        if is_fixed || name.starts_with(b"-") {
            return;
        }
        match classify(name) {
            Variable::Harmless => {}
            Variable::Unknown => self.tallies.unknown_variable.add(place),
            Variable::Weak(name) => self.report.add(
                Finding::new(Low, FindingKind::DoasEnvironment)
                    .at(place)
                    .option(name),
            ),
            Variable::Dangerous(name) => self
                .report
                .add(Finding::new(severity, kind).at(place).option(name)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    /// Words of the first line, or `None` if it has an error.
    fn words(text: &str) -> Option<Vec<String>> {
        let mut lexer = Lexer {
            rest: text.as_bytes(),
            line: 1,
        };
        let mut words = Vec::new();
        loop {
            match lexer.token() {
                Ok(Token::Word(word)) => words.push(word.bytes().map(char::from).collect()),
                Ok(Token::Open) => words.push(String::from("{")),
                Ok(Token::Close) => words.push(String::from("}")),
                Ok(Token::End) => return Some(words),
                Err(Fault) => return None,
            }
        }
    }

    #[test]
    fn tokens() {
        for (text, expected) in [
            ("a  b\tc#d", &["a", "b", "c"][..]),
            ("a{b}", &["a", "{", "b", "}"]),
            (r#""a b"c\ d"#, &["a bc d"]),
            ("a \\\n b\nc", &["a", "b"]),
            ("a\\\nb", &["ab"]),
            (r#"a """#, &["a", ""]),
            (r#""a\"b""#, &["a\"b"]),
            ("# \0", &[]),
        ] {
            assert_eq!(words(text).as_deref(), Some(&to_strings(expected)[..]), "{text:?}");
        }
        for text in ["\"a", "\"a\nb\"", "a\0", "a\\", "\"a\\\nb\""] {
            assert!(words(text).is_none(), "{text:?}");
        }
        assert!(words(&"a".repeat(MAX_WORD)).is_some());
        assert!(words(&"a".repeat(MAX_WORD + 1)).is_none());
    }

    fn to_strings(words: &[&str]) -> Vec<String> {
        words.iter().copied().map(String::from).collect()
    }

    fn is_rule(text: &str) -> bool {
        let mut lexer = Lexer {
            rest: text.as_bytes(),
            line: 1,
        };
        match lexer.token() {
            Ok(Token::Word(first)) => Rule::read(&mut lexer, first).is_ok(),
            _ => false,
        }
    }

    #[test]
    fn grammar() {
        for text in [
            "permit bob",
            "permit nopass keepenv setenv { A -B C=d } :wheel as root cmd /bin/a args b c",
            "permit bob cmd a args",
            "deny bob as root cmd a",
            "permit \"nopass\"",
            // An escaped letter does not make a name of a keyword, a joined line does.
            "\\permit no\\pass bob",
            "permit no\\\npass",
        ] {
            assert!(is_rule(text), "{text}");
        }
        for text in [
            "allow bob",
            "\"permit\" bob",
            "permit",
            "permit nopass",
            "permit \\nopass",
            "permit nopass persist bob",
            "permit setenv { A } setenv { B } bob",
            "permit setenv A bob",
            "permit setenv { A bob",
            "deny nopass bob",
            "permit bob args a",
            "permit bob cmd a as root",
            "permit bob cmd a args cmd",
            "permit bob {",
        ] {
            assert!(!is_rule(text), "{text}");
        }
    }
}
