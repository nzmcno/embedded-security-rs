//! Expressions of a rule: `key{attribute} operator "value"`.

use crate::finding::{FindingKind, Severity};
use crate::lines::is_blank;

/// How many expressions of a rule are evaluated.
pub(crate) const MAX_TOKENS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Key {
    Action,
    Attr,
    Attrs,
    Const,
    Devpath,
    Driver,
    Drivers,
    Env,
    Goto,
    Group,
    Import,
    Kernel,
    Kernels,
    Label,
    Mode,
    Name,
    Options,
    Owner,
    Program,
    Result,
    Run,
    SecLabel,
    Subsystem,
    Subsystems,
    Symlink,
    Sysctl,
    Tag,
    Tags,
    Test,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operator {
    /// `==`
    Equal,
    /// `!=`
    Unequal,
    /// `=`
    Assign,
    /// `+=`
    Add,
    /// `-=`
    Remove,
    /// `:=`
    Final,
}

impl Operator {
    const fn bit(self) -> u8 {
        1u8 << (self as u8)
    }

    const fn is_comparison(self) -> bool {
        matches!(self, Self::Equal | Self::Unequal)
    }
}

const COMPARE: u8 = Operator::Equal.bit() | Operator::Unequal.bit();
const ASSIGN: u8 = Operator::Assign.bit();
const ADD: u8 = Operator::Add.bit();
const REMOVE: u8 = Operator::Remove.bit();
const FINAL: u8 = Operator::Final.bit();

/// Whether a key has something in braces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Braces {
    Never,
    Optional,
    Always,
}

struct Entry {
    name: &'static str,
    key: Key,
    braces: Braces,
    operators: u8,
}

const fn entry(name: &'static str, key: Key, braces: Braces, operators: u8) -> Entry {
    Entry {
        name,
        key,
        braces,
        operators,
    }
}

static KEYS: [Entry; 29] = [
    entry("ACTION", Key::Action, Braces::Never, COMPARE),
    entry("ATTR", Key::Attr, Braces::Always, COMPARE | ASSIGN),
    entry("ATTRS", Key::Attrs, Braces::Always, COMPARE),
    entry("CONST", Key::Const, Braces::Always, COMPARE),
    entry("DEVPATH", Key::Devpath, Braces::Never, COMPARE),
    entry("DRIVER", Key::Driver, Braces::Never, COMPARE),
    entry("DRIVERS", Key::Drivers, Braces::Never, COMPARE),
    entry("ENV", Key::Env, Braces::Always, COMPARE | ASSIGN | ADD),
    entry("GOTO", Key::Goto, Braces::Never, ASSIGN),
    entry("GROUP", Key::Group, Braces::Never, ASSIGN | FINAL),
    entry(
        "IMPORT",
        Key::Import,
        Braces::Always,
        COMPARE | ASSIGN | ADD | FINAL,
    ),
    entry("KERNEL", Key::Kernel, Braces::Never, COMPARE),
    entry("KERNELS", Key::Kernels, Braces::Never, COMPARE),
    entry("LABEL", Key::Label, Braces::Never, ASSIGN),
    entry("MODE", Key::Mode, Braces::Never, ASSIGN | FINAL),
    entry("NAME", Key::Name, Braces::Never, COMPARE | ASSIGN | FINAL),
    entry("OPTIONS", Key::Options, Braces::Never, ASSIGN | ADD | FINAL),
    entry("OWNER", Key::Owner, Braces::Never, ASSIGN | FINAL),
    entry(
        "PROGRAM",
        Key::Program,
        Braces::Never,
        COMPARE | ASSIGN | ADD | FINAL,
    ),
    entry("RESULT", Key::Result, Braces::Never, COMPARE),
    entry("RUN", Key::Run, Braces::Optional, ASSIGN | ADD | FINAL),
    entry("SECLABEL", Key::SecLabel, Braces::Always, ASSIGN | ADD),
    entry("SUBSYSTEM", Key::Subsystem, Braces::Never, COMPARE),
    entry("SUBSYSTEMS", Key::Subsystems, Braces::Never, COMPARE),
    entry(
        "SYMLINK",
        Key::Symlink,
        Braces::Never,
        COMPARE | ASSIGN | ADD | REMOVE | FINAL,
    ),
    entry("SYSCTL", Key::Sysctl, Braces::Always, COMPARE | ASSIGN),
    // systemd's manual does not list `:=`, that of eudev does.
    entry(
        "TAG",
        Key::Tag,
        Braces::Never,
        COMPARE | ASSIGN | ADD | REMOVE | FINAL,
    ),
    entry("TAGS", Key::Tags, Braces::Never, COMPARE),
    entry("TEST", Key::Test, Braces::Optional, COMPARE),
];

/// A part of the text of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    start: u16,
    end: u16,
}

impl Span {
    const EMPTY: Self = Self { start: 0, end: 0 };

    /// The text is at most `MAX_RULE` long, so the numbers fit.
    fn new(start: usize, end: usize) -> Self {
        let small = |number: usize| u16::try_from(number).unwrap_or(u16::MAX);
        Self {
            start: small(start),
            end: small(end),
        }
    }

    fn of(self, text: &[u8]) -> &[u8] {
        text.get(usize::from(self.start)..usize::from(self.end))
            .unwrap_or_default()
    }
}

/// One expression with a known key.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Token {
    pub(crate) key: Key,
    pub(crate) operator: Operator,
    /// `i"..."`
    pub(crate) any_case: bool,
    attribute: Span,
    value: Span,
}

impl Token {
    /// What is in braces. Empty if there is nothing.
    pub(crate) fn attribute(self, text: &[u8]) -> &[u8] {
        self.attribute.of(text)
    }

    pub(crate) fn value(self, text: &[u8]) -> &[u8] {
        self.value.of(text)
    }

    /// Whether the expression is a condition.
    pub(crate) const fn is_condition(self) -> bool {
        match self.key {
            Key::Action
            | Key::Attrs
            | Key::Const
            | Key::Devpath
            | Key::Driver
            | Key::Drivers
            | Key::Import
            | Key::Kernel
            | Key::Kernels
            | Key::Program
            | Key::Result
            | Key::Subsystem
            | Key::Subsystems
            | Key::Tags
            | Key::Test => true,
            Key::Attr | Key::Env | Key::Name | Key::Symlink | Key::Sysctl | Key::Tag => {
                self.operator.is_comparison()
            }
            Key::Goto
            | Key::Group
            | Key::Label
            | Key::Mode
            | Key::Options
            | Key::Owner
            | Key::Run
            | Key::SecLabel => false,
        }
    }

    /// A condition with the opposite meaning.
    pub(crate) const fn opposite(mut self) -> Self {
        self.operator = match self.operator {
            Operator::Unequal => Operator::Equal,
            _ => Operator::Unequal,
        };
        self
    }
}

/// The expressions of a rule.
pub(crate) struct Rule {
    tokens: [Option<Token>; MAX_TOKENS],
    len: usize,
    /// udev ignores the whole rule.
    pub(crate) is_ignored: bool,
    /// There are more expressions than fit.
    pub(crate) is_cut: bool,
}

impl Rule {
    /// The expressions in the order of the text.
    pub(crate) fn tokens(&self) -> impl Iterator<Item = Token> + Clone + '_ {
        self.tokens.iter().copied().flatten()
    }

    /// The values of a key.
    pub(crate) fn values<'t>(
        &'t self,
        key: Key,
        text: &'t [u8],
    ) -> impl Iterator<Item = &'t [u8]> + 't {
        self.tokens()
            .filter(move |token| token.key == key)
            .map(move |token| token.value(text))
    }

    fn push(&mut self, token: Token) -> bool {
        match self.tokens.get_mut(self.len) {
            Some(place) => {
                *place = Some(token);
                self.len = self.len.saturating_add(1);
                true
            }
            None => false,
        }
    }
}

/// Divides a rule into expressions and removes escapes from values in place.
///
/// Expressions with a wrong operator or attribute are kept. `report` gets what is wrong
/// with the form.
pub(crate) fn read(text: &mut [u8], mut report: impl FnMut(Severity, FindingKind)) -> Rule {
    let mut rule = Rule {
        tokens: [None; MAX_TOKENS],
        len: 0,
        is_ignored: false,
        is_cut: false,
    };
    let mut release = 0u16;
    let mut at = 0usize;
    loop {
        at = skip(text, at, |byte| is_blank(byte) || byte == b',');
        if at >= text.len() {
            break;
        }
        let Some(raw) = read_expression(text, at) else {
            rule.is_ignored = true;
            report(Severity::Medium, FindingKind::RuleBroken);
            break;
        };
        at = raw.next;
        if raw.has_unclear_escape {
            report(Severity::Medium, FindingKind::ValueUnclear);
        }
        let name = raw.name.of(text);
        let Some(entry) = KEYS.iter().find(|entry| entry.name.as_bytes() == name) else {
            rule.is_ignored = true;
            report(Severity::Medium, FindingKind::KeyUnknown);
            continue;
        };
        let attribute = raw.attribute.map(|span| span.of(text));
        if !is_attribute_right(entry, attribute) {
            rule.is_ignored = true;
            report(Severity::Medium, FindingKind::AttributeWrong);
        }
        if entry.operators & raw.operator.bit() == 0
            || (raw.any_case && !raw.operator.is_comparison())
        {
            rule.is_ignored = true;
            report(Severity::Medium, FindingKind::OperatorWrong);
        }
        release = release.max(first_release(entry.key, attribute, &raw));
        let is_kept = rule.push(Token {
            key: entry.key,
            operator: raw.operator,
            any_case: raw.any_case,
            attribute: raw.attribute.unwrap_or(Span::EMPTY),
            value: raw.value,
        });
        if !is_kept {
            rule.is_cut = true;
            report(Severity::High, FindingKind::TooManyExpressions);
            break;
        }
    }
    // Nothing but commas.
    if rule.len == 0 && !rule.is_ignored {
        rule.is_ignored = true;
        report(Severity::Medium, FindingKind::RuleBroken);
    }
    if release > 0 {
        report(Severity::Info, FindingKind::NeedsRelease(release));
    }
    rule
}

/// The release of systemd whose manual names a form first, 0 if it is old.
fn first_release(key: Key, attribute: Option<&[u8]>, raw: &Raw) -> u16 {
    let constant = match (key, attribute) {
        (Key::Const, Some(b"cvm")) => 254,
        (Key::Const, _) => 244,
        _ => 0,
    };
    let prefix = if raw.any_case {
        257
    } else if raw.has_escapes {
        247
    } else {
        0
    };
    constant.max(prefix)
}

fn is_attribute_right(entry: &Entry, attribute: Option<&[u8]>) -> bool {
    let is_present = match (entry.braces, attribute) {
        (Braces::Never, None) | (Braces::Optional, None) => return true,
        (Braces::Never, Some(_)) | (Braces::Always, None) => return false,
        (_, Some(attribute)) => attribute,
    };
    let known: &[&[u8]] = match entry.key {
        Key::Const => &[b"arch", b"virt", b"cvm"],
        Key::Import => &[
            b"program", b"builtin", b"file", b"db", b"cmdline", b"parent",
        ],
        Key::Run => &[b"program", b"builtin"],
        Key::Test => return parse_mode(is_present).is_some_and(|mask| mask != 0),
        _ => return !is_present.is_empty(),
    };
    known.contains(&is_present)
}

/// Reads an octal number of at most 7777.
pub(crate) fn parse_mode(text: &[u8]) -> Option<u16> {
    if text.is_empty() {
        return None;
    }
    let mut mode = 0u16;
    for byte in text {
        let digit = match byte {
            b'0'..=b'7' => u16::from(*byte - b'0'),
            _ => return None,
        };
        mode = mode.checked_mul(8)?.checked_add(digit)?;
    }
    (mode <= 0o7777).then_some(mode)
}

/// An expression before its key is looked up.
struct Raw {
    name: Span,
    attribute: Option<Span>,
    operator: Operator,
    any_case: bool,
    has_escapes: bool,
    has_unclear_escape: bool,
    value: Span,
    /// Where the next one begins.
    next: usize,
}

fn read_expression(text: &mut [u8], start: usize) -> Option<Raw> {
    let mut at = skip(text, start, |byte| {
        byte.is_ascii_alphanumeric() || byte == b'_'
    });
    if at == start {
        return None;
    }
    let name = Span::new(start, at);
    let mut attribute = None;
    if text.get(at) == Some(&b'{') {
        let first = at.saturating_add(1);
        let end = skip(text, first, |byte| byte != b'}');
        if end >= text.len() {
            return None;
        }
        attribute = Some(Span::new(first, end));
        at = end.saturating_add(1);
    }
    at = skip(text, at, is_blank);
    let (operator, length) = match text.get(at..)? {
        [b'=', b'=', ..] => (Operator::Equal, 2),
        [b'!', b'=', ..] => (Operator::Unequal, 2),
        [b'+', b'=', ..] => (Operator::Add, 2),
        [b'-', b'=', ..] => (Operator::Remove, 2),
        [b':', b'=', ..] => (Operator::Final, 2),
        [b'=', ..] => (Operator::Assign, 1),
        _ => return None,
    };
    at = skip(text, at.saturating_add(length), is_blank);
    let (has_escapes, any_case, length) = match text.get(at..)? {
        [b'"', ..] => (false, false, 1),
        [b'e', b'"', ..] => (true, false, 2),
        [b'i', b'"', ..] => (false, true, 2),
        [b'e', b'i', b'"', ..] | [b'i', b'e', b'"', ..] => (true, true, 3),
        _ => return None,
    };
    let first = at.saturating_add(length);
    let value = read_value(text, first, has_escapes)?;
    Some(Raw {
        name,
        attribute,
        operator,
        any_case,
        has_escapes,
        has_unclear_escape: value.is_unclear,
        value: Span::new(first, value.end),
        next: value.next,
    })
}

struct Value {
    /// Where the text without escapes ends.
    end: usize,
    /// Behind the closing quote.
    next: usize,
    is_unclear: bool,
}

/// Reads a value up to its closing quote. Escapes only get shorter, so the text is
/// changed in place.
fn read_value(text: &mut [u8], start: usize, has_escapes: bool) -> Option<Value> {
    let mut from = start;
    let mut to = start;
    let mut is_unclear = false;
    loop {
        let (byte, length) = match text.get(from..)? {
            [] => return None,
            [b'"', ..] => {
                return Some(Value {
                    end: to,
                    next: from.saturating_add(1),
                    is_unclear,
                })
            }
            [b'\\', b'"', ..] => (b'"', 2),
            [b'\\', rest @ ..] if has_escapes => match unescape(rest) {
                Some((byte, length)) => (byte, length + 1),
                None => {
                    is_unclear = true;
                    (b'\\', 1)
                }
            },
            [byte, ..] => (*byte, 1),
        };
        if let Some(place) = text.get_mut(to) {
            *place = byte;
        }
        to = to.saturating_add(1);
        from = from.saturating_add(length);
    }
}

/// Reads what follows a backslash. Returns the byte and how much was read.
fn unescape(rest: &[u8]) -> Option<(u8, usize)> {
    let (byte, length) = match rest {
        [b'a', ..] => (7, 1),
        [b'b', ..] => (8, 1),
        [b't', ..] => (b'\t', 1),
        [b'n', ..] => (b'\n', 1),
        [b'v', ..] => (11, 1),
        [b'f', ..] => (12, 1),
        [b'r', ..] => (b'\r', 1),
        [b's', ..] => (b' ', 1),
        [other @ (b'\\' | b'\''), ..] => (*other, 1),
        [b'x', high, low, ..] => {
            let digit = |byte: u8| char::from(byte).to_digit(16);
            let number = digit(*high)?.checked_mul(16)?.checked_add(digit(*low)?)?;
            (u8::try_from(number).ok()?, 3)
        }
        [b'0'..=b'7', ..] => {
            let number = parse_mode(rest.get(..3)?)?;
            (u8::try_from(number).ok()?, 3)
        }
        _ => return None,
    };
    // NUL is not allowed.
    (byte != 0).then_some((byte, length))
}

/// The first place from `at` on that does not fit.
fn skip(text: &[u8], at: usize, fits: impl Fn(u8) -> bool) -> usize {
    let length = text
        .get(at..)
        .unwrap_or_default()
        .iter()
        .take_while(|byte| fits(**byte))
        .count();
    at.saturating_add(length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    /// Reads a rule. Returns the expressions, the problems and whether it is ignored.
    fn parse(text: &str) -> (Vec<(Key, Operator, String, String)>, Vec<FindingKind>, bool) {
        let mut text = text.as_bytes().to_vec();
        let mut problems = Vec::new();
        let rule = read(&mut text, |_, kind| problems.push(kind));
        let string = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        let tokens = rule
            .tokens()
            .map(|token| {
                (
                    token.key,
                    token.operator,
                    string(token.attribute(&text)),
                    string(token.value(&text)),
                )
            })
            .collect();
        (tokens, problems, rule.is_ignored)
    }

    fn only_value(text: &str) -> String {
        let (tokens, problems, is_ignored) = parse(text);
        assert_eq!(tokens.len(), 1, "{text}");
        assert!(!is_ignored, "{text}");
        assert!(!problems.contains(&FindingKind::ValueUnclear), "{text}");
        tokens[0].3.clone()
    }

    fn problems(text: &str) -> Vec<FindingKind> {
        let (_, problems, is_ignored) = parse(text);
        assert!(is_ignored, "{text}");
        problems
    }

    #[test]
    fn expressions() {
        let (tokens, problems, is_ignored) =
            parse(r#"KERNEL == "a|b" ,ATTR{x y}!="", RUN{program} += "/b 'c' \"d\"" MODE:="0600","#);
        let string = String::from;
        assert_eq!(
            tokens,
            [
                (Key::Kernel, Operator::Equal, string(""), string("a|b")),
                (Key::Attr, Operator::Unequal, string("x y"), string("")),
                (
                    Key::Run,
                    Operator::Add,
                    string("program"),
                    string("/b 'c' \"d\"")
                ),
                (Key::Mode, Operator::Final, string(""), string("0600")),
            ]
        );
        assert!(problems.is_empty() && !is_ignored);
    }

    #[test]
    fn escapes() {
        assert_eq!(only_value(r#"ENV{a}="\t\x41\\b""#), r"\t\x41\\b");
        assert_eq!(only_value(r#"ENV{a}=e"\x41\101\\\"\s""#), "AA\\\" ");
        let (tokens, problems, is_ignored) = parse(r#"ENV{a}=e"\u0041\x00""#);
        assert_eq!(tokens[0].3, r"\u0041\x00");
        assert!(problems.contains(&FindingKind::ValueUnclear) && !is_ignored);
    }

    #[test]
    fn broken_rules() {
        for text in [
            "x",
            "MODE",
            "MODE=0600",
            "MODE=\"0600",
            "MODE=\"0600\\\"",
            "MODE \"0600\"",
            "ATTR{a=\"b\"",
            "=\"a\"",
            "{a}=\"b\"",
            "\u{FEFF}MODE=\"0600\"",
            "MODE=E\"0600\"",
            "MODE<\"0600\"",
            ", ,",
        ] {
            assert_eq!(problems(text), [FindingKind::RuleBroken], "{text}");
        }
        // What stands in front is kept.
        let (tokens, _, is_ignored) = parse("KERNEL==\"a\", MODE=0600");
        assert!(tokens.len() == 1 && is_ignored);
    }

    #[test]
    fn wrong_keys_attributes_and_operators() {
        for text in [
            "Mode=\"0600\"",
            "SYSFS{a}==\"b\"",
            "BUS==\"usb\"",
            "MODES=\"0600\"",
            "WAIT_FOR=\"a\"",
        ] {
            assert_eq!(problems(text), [FindingKind::KeyUnknown], "{text}");
        }
        for text in [
            "MODE{a}=\"0600\"",
            "ENV=\"a\"",
            "ATTR{}=\"a\"",
            "IMPORT{files}=\"a\"",
            "RUN{fail_event_on_error}=\"a\"",
            "TEST{0}==\"a\"",
            "TEST{8}==\"a\"",
        ] {
            assert_eq!(problems(text), [FindingKind::AttributeWrong], "{text}");
        }
        for text in [
            "MODE==\"0600\"",
            "MODE+=\"0600\"",
            "KERNEL=\"a\"",
            "RUN==\"a\"",
            "OPTIONS-=\"watch\"",
            "ATTRS{a}=\"b\"",
        ] {
            assert_eq!(problems(text), [FindingKind::OperatorWrong], "{text}");
        }
    }

    #[test]
    fn releases() {
        for (text, release) in [
            ("KERNEL==i\"a\"", 257),
            ("KERNEL==ei\"a\"", 257),
            ("ENV{a}=e\"a\"", 247),
            ("CONST{arch}==\"arm\"", 244),
            ("CONST{cvm}==\"a\"", 254),
        ] {
            let (_, problems, is_ignored) = parse(text);
            assert_eq!(problems, [FindingKind::NeedsRelease(release)], "{text}");
            assert!(!is_ignored);
        }
        assert!(problems("MODE=i\"0600\"").contains(&FindingKind::OperatorWrong));
    }

    #[test]
    fn many_expressions() {
        let rule = |count: usize| "ENV{a}=\"b\",".repeat(count);
        let (tokens, problems, _) = parse(&rule(MAX_TOKENS));
        assert!(tokens.len() == MAX_TOKENS && problems.is_empty());
        let (tokens, problems, _) = parse(&rule(MAX_TOKENS + 1));
        assert_eq!(tokens.len(), MAX_TOKENS);
        assert_eq!(problems, [FindingKind::TooManyExpressions]);
    }

    #[test]
    fn modes() {
        for (text, mode) in [
            ("0", Some(0)),
            ("666", Some(0o666)),
            ("0666", Some(0o666)),
            ("0000000666", Some(0o666)),
            ("7777", Some(0o7777)),
            ("10000", None),
            ("999999999999", None),
            ("0668", None),
            ("", None),
            ("u=rw", None),
            (" 666", None),
        ] {
            assert_eq!(parse_mode(text.as_bytes()), mode, "{text}");
        }
    }

    #[test]
    fn every_key_is_listed_once() {
        for (index, entry) in KEYS.iter().enumerate() {
            let is_same = |other: &Entry| other.name == entry.name || other.key == entry.key;
            assert_eq!(KEYS.iter().position(is_same), Some(index));
        }
    }
}
