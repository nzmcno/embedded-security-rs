//! Reads the structure of a text: groups, lists and values with their names.
//!
//! An error does not end the reading. It is reported, and the rest is read as
//! well as possible, since the owner should see everything in one run.

use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::lexer::{Lexer, Token};
use crate::text::{Style, Text};

/// Groups, lists and arrays inside of each other, without the outermost group.
pub(crate) const MAX_DEPTH: usize = 16;
/// Names that are compared, in all groups that are open at the same time.
const MAX_NAMES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shape {
    /// `{ }`
    Group,
    /// `( )` or `[ ]`. Each format has its own rules for the difference; they do
    /// not matter here.
    List,
}

#[derive(Clone, Copy)]
pub(crate) enum Value<'a> {
    Text(Text<'a>),
    Flag(bool),
    Number(i64),
    /// A number with a dot or an exponent, `null` of JSON, or no value at all.
    Other,
}

#[derive(Clone, Copy)]
pub(crate) enum Event<'a> {
    /// A group or list starts. Things in a list have no name.
    Open(Option<Text<'a>>, Shape),
    /// The group or list that was opened last ends. Each one is closed, also if
    /// the text ends before.
    Close,
    Scalar(Option<Text<'a>>, Value<'a>),
}

/// The findings that depend on the kind of file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Config,
    Description,
}

#[derive(Clone, Copy)]
struct Frame {
    shape: Shape,
    /// Number of names when it was opened.
    names: usize,
    /// The last thing was a value, so a separator may follow.
    has_value: bool,
    /// The last thing was a comma.
    has_comma: bool,
}

pub(crate) struct Reader<'a> {
    lexer: Lexer<'a>,
    style: Style,
    kind: Kind,
    /// The first one stands for the whole text.
    frames: [Frame; MAX_DEPTH + 1],
    depth: usize,
    names: [Option<(Text<'a>, u32)>; MAX_NAMES],
    names_used: usize,
    is_at_end: bool,
    has_syntax_error: bool,
    is_too_deep: bool,
    has_too_many_names: bool,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(text: &'a [u8], kind: Kind) -> Self {
        // SWUpdate reads its own configuration with libconfig only.
        let is_json = kind == Kind::Description && text.trim_ascii_start().starts_with(b"{");
        let style = if is_json { Style::Json } else { Style::Libconfig };
        let mut lexer = Lexer::new(text, style);
        if is_json {
            // The bracket of the outermost group.
            lexer.next();
        }
        let frame = Frame {
            shape: Shape::Group,
            names: 0,
            has_value: false,
            has_comma: false,
        };
        Self {
            lexer,
            style,
            kind,
            frames: [frame; MAX_DEPTH + 1],
            depth: 0,
            names: [None; MAX_NAMES],
            names_used: 0,
            is_at_end: false,
            has_syntax_error: false,
            is_too_deep: false,
            has_too_many_names: false,
        }
    }

    /// The next event with its line.
    pub(crate) fn next(&mut self, report: &mut Report<'_>) -> Option<(Event<'a>, u32)> {
        loop {
            let (token, line) = self.lexer.next();
            if self.is_at_end {
                // Behind the last bracket of JSON.
                if !matches!(token, Token::End) {
                    self.syntax_error(line, report);
                    continue;
                }
                return None;
            }
            match token {
                Token::End => return self.end(line, report),
                Token::Sign(sign @ (b'}' | b')' | b']')) => {
                    if self.close(sign, line, report) {
                        return Some((Event::Close, line));
                    }
                }
                Token::Sign(sign @ (b',' | b';')) => self.separator(sign, line, report),
                Token::Include => self.include(line, report),
                Token::Bad => self.syntax_error(line, report),
                token => {
                    let event = if self.top().shape == Shape::Group {
                        self.setting(token, line, report)
                    } else {
                        self.start_value(line, report);
                        self.value(None, token, line, line, report)
                    };
                    if event.is_some() {
                        return event;
                    }
                }
            }
        }
    }

    fn top(&self) -> Frame {
        // `depth` never exceeds the last place.
        self.frames[self.depth.min(MAX_DEPTH)]
    }

    fn top_mut(&mut self) -> &mut Frame {
        &mut self.frames[self.depth.min(MAX_DEPTH)]
    }

    /// One error often causes others, so only the first one is reported.
    fn syntax_error(&mut self, line: u32, report: &mut Report<'_>) {
        if !self.has_syntax_error {
            self.has_syntax_error = true;
            let kind = FindingKind::SyntaxError;
            report(Finding::new(Severity::High, kind, line));
        }
    }

    fn end(&mut self, line: u32, report: &mut Report<'_>) -> Option<(Event<'a>, u32)> {
        if self.depth == 0 {
            if self.style == Style::Json {
                self.syntax_error(line, report);
            }
            return None;
        }
        self.syntax_error(line, report);
        self.pop();
        Some((Event::Close, line))
    }

    fn pop(&mut self) {
        self.names_used = self.top().names;
        self.depth = self.depth.saturating_sub(1);
    }

    /// `true` if a group or list ends here.
    fn close(&mut self, sign: u8, line: u32, report: &mut Report<'_>) -> bool {
        let top = self.top();
        let is_match = (sign == b'}') == (top.shape == Shape::Group);
        let has_last_comma = top.has_comma && self.style == Style::Json;
        if self.depth == 0 {
            if is_match && self.style == Style::Json {
                self.is_at_end = true;
                if has_last_comma {
                    self.syntax_error(line, report);
                }
            } else {
                self.syntax_error(line, report);
            }
            return false;
        }
        if !is_match || has_last_comma {
            self.syntax_error(line, report);
        }
        self.pop();
        true
    }

    fn separator(&mut self, sign: u8, line: u32, report: &mut Report<'_>) {
        let has_semicolon = self.top().shape == Shape::Group && self.style == Style::Libconfig;
        let is_allowed = self.top().has_value && (sign == b',' || has_semicolon);
        if !is_allowed {
            self.syntax_error(line, report);
        }
        let top = self.top_mut();
        top.has_value = false;
        top.has_comma = sign == b',';
    }

    /// Checks what stands between two values.
    fn start_value(&mut self, line: u32, report: &mut Report<'_>) {
        // The separator between settings of libconfig is optional.
        let is_optional = self.top().shape == Shape::Group && self.style == Style::Libconfig;
        if self.top().has_value && !is_optional {
            self.syntax_error(line, report);
        }
        let top = self.top_mut();
        top.has_value = true;
        top.has_comma = false;
    }

    /// An include brings settings that this crate does not see.
    fn include(&mut self, line: u32, report: &mut Report<'_>) {
        let severity = match self.kind {
            Kind::Config => Severity::Medium,
            Kind::Description => Severity::High,
        };
        let kind = FindingKind::IncludeNotFollowed;
        report(Finding::new(severity, kind, line));
        let before = self.lexer.clone();
        let (token, line) = self.lexer.next();
        let has_path = matches!(token, Token::Quoted(_));
        if !has_path || self.style == Style::Json {
            self.syntax_error(line, report);
        }
        if !has_path {
            // It may be a bracket, which must not get lost.
            self.lexer = before;
        }
    }

    /// A name with its value. `first` is what stands at the place of the name.
    fn setting(
        &mut self,
        first: Token<'a>,
        line: u32,
        report: &mut Report<'_>,
    ) -> Option<(Event<'a>, u32)> {
        self.start_value(line, report);
        // An error in libconfig. Comments may stand between the pieces of such a
        // name, and comparing it with all others would read them again and again.
        let is_wrongly_quoted =
            matches!(first, Token::Quoted(_)) && self.style == Style::Libconfig;
        let name = match first {
            Token::Word(word) => {
                let is_right = self.style == Style::Libconfig && is_name(word);
                if word.contains(&b'.') && self.style == Style::Libconfig {
                    let kind = FindingKind::NameWithDot;
                    report(Finding::new(Severity::Medium, kind, line));
                } else if !is_right {
                    self.syntax_error(line, report);
                }
                Text::new(word, Style::Bare)
            }
            Token::Quoted(text) => {
                if is_wrongly_quoted {
                    self.syntax_error(line, report);
                }
                escapes(text, line, report);
                text
            }
            // A value or a bracket without a name.
            token => {
                self.syntax_error(line, report);
                return self.value(None, token, line, line, report);
            }
        };
        if !is_wrongly_quoted {
            self.remember(name, line, report);
        }
        let (mut token, mut value_line) = self.lexer.next();
        match token {
            Token::Sign(sign @ (b'=' | b':')) => {
                if sign == b'=' && self.style == Style::Json {
                    self.syntax_error(value_line, report);
                }
                (token, value_line) = self.lexer.next();
            }
            _ => self.syntax_error(value_line, report),
        }
        self.value(Some(name), token, line, value_line, report)
    }

    /// `line` is where the name stands, or the value if it has none.
    fn value(
        &mut self,
        name: Option<Text<'a>>,
        token: Token<'a>,
        line: u32,
        value_line: u32,
        report: &mut Report<'_>,
    ) -> Option<(Event<'a>, u32)> {
        let value = match token {
            Token::Sign(b'{') => return self.open(name, Shape::Group, line, report),
            Token::Sign(b'(' | b'[') => {
                if matches!(token, Token::Sign(b'(')) && self.style == Style::Json {
                    self.syntax_error(value_line, report);
                }
                return self.open(name, Shape::List, line, report);
            }
            Token::Quoted(text) => {
                escapes(text, value_line, report);
                Value::Text(text)
            }
            Token::Word(word) if word.starts_with(b"@@") => {
                // Not valid before the build system has replaced it.
                Value::Text(Text::new(word, Style::Bare))
            }
            Token::Word(word) => {
                let value = scalar(word);
                let is_null = self.style == Style::Json && word == b"null";
                if value.is_none() && !is_null {
                    self.syntax_error(value_line, report);
                }
                value.unwrap_or(Value::Other)
            }
            Token::Sign(sign @ (b'}' | b')' | b']')) => {
                self.syntax_error(value_line, report);
                // A name without a value at the end of a group is lost.
                return self
                    .close(sign, value_line, report)
                    .then_some((Event::Close, value_line));
            }
            Token::End => {
                self.syntax_error(value_line, report);
                return self.end(value_line, report);
            }
            Token::Sign(_) | Token::Include | Token::Bad => {
                self.syntax_error(value_line, report);
                Value::Other
            }
        };
        Some((Event::Scalar(name, value), line))
    }

    fn open(
        &mut self,
        name: Option<Text<'a>>,
        shape: Shape,
        line: u32,
        report: &mut Report<'_>,
    ) -> Option<(Event<'a>, u32)> {
        if self.depth == MAX_DEPTH {
            if !self.is_too_deep {
                self.is_too_deep = true;
                report(Finding::new(Severity::High, FindingKind::TooDeep, line));
            }
            self.skip();
            return None;
        }
        self.depth += 1;
        *self.top_mut() = Frame {
            shape,
            names: self.names_used,
            has_value: false,
            has_comma: false,
        };
        Some((Event::Open(name, shape), line))
    }

    /// Skips the rest of a group or list with everything in it.
    fn skip(&mut self) {
        let mut open = 1usize;
        while open > 0 {
            match self.lexer.next().0 {
                Token::Sign(b'{' | b'(' | b'[') => open = open.saturating_add(1),
                Token::Sign(b'}' | b')' | b']') => open -= 1,
                Token::End => return,
                _ => {}
            }
        }
    }

    /// Reports a name that its group already has.
    fn remember(&mut self, name: Text<'a>, line: u32, report: &mut Report<'_>) {
        let own = self.names.get(self.top().names..self.names_used);
        let same = own
            .unwrap_or_default()
            .iter()
            .flatten()
            .find(|(other, _)| other.is_same_as(name));
        if let Some((_, first)) = same {
            let kind = FindingKind::NameRepeated;
            report(Finding::new(Severity::High, kind, line).related_to(*first));
        } else if let Some(place) = self.names.get_mut(self.names_used) {
            *place = Some((name, line));
            self.names_used += 1;
        } else if !self.has_too_many_names {
            self.has_too_many_names = true;
            let kind = FindingKind::TooManyNames;
            report(Finding::new(Severity::Medium, kind, line));
        }
    }
}

fn escapes(text: Text<'_>, line: u32, report: &mut Report<'_>) {
    if text.has_unknown_escape() {
        let kind = FindingKind::EscapeUnknown;
        report(Finding::new(Severity::Medium, kind, line));
    }
}

/// A name as the manual of libconfig allows it.
fn is_name(word: &[u8]) -> bool {
    word.first()
        .is_some_and(|first| first.is_ascii_alphabetic() || *first == b'*')
        && word
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'*'))
}

/// A value without quotes. `None` if it is none.
fn scalar(word: &[u8]) -> Option<Value<'static>> {
    if word.eq_ignore_ascii_case(b"true") {
        return Some(Value::Flag(true));
    }
    if word.eq_ignore_ascii_case(b"false") {
        return Some(Value::Flag(false));
    }
    if let Some(number) = integer(word) {
        return Some(Value::Number(number));
    }
    is_real(word).then_some(Value::Other)
}

/// Digits with at most one dot, and perhaps an exponent.
fn is_real(word: &[u8]) -> bool {
    let mut parts = without_sign(word).splitn(2, |byte| matches!(byte, b'e' | b'E'));
    let mantissa = parts.next().unwrap_or_default();
    let dots = mantissa.iter().filter(|byte| **byte == b'.').count();
    let digits = mantissa.iter().filter(|byte| byte.is_ascii_digit()).count();
    let has_exponent = parts.next().map_or(true, |exponent| {
        let digits = without_sign(exponent);
        !digits.is_empty() && digits.iter().all(u8::is_ascii_digit)
    });
    dots <= 1 && digits > 0 && dots + digits == mantissa.len() && has_exponent
}

fn without_sign(word: &[u8]) -> &[u8] {
    match word {
        [b'-' | b'+', rest @ ..] => rest,
        _ => word,
    }
}

/// Numbers that do not fit become the largest one.
fn integer(word: &[u8]) -> Option<i64> {
    let (is_negative, digits) = match word.split_first()? {
        (b'-', rest) => (true, rest),
        (b'+', rest) => (false, rest),
        _ => (false, word),
    };
    let (digits, radix) = match digits {
        [b'0', b'x' | b'X', rest @ ..] => (rest, 16),
        [b'0', b'b' | b'B', rest @ ..] => (rest, 2),
        [b'0', b'o' | b'O' | b'q' | b'Q', rest @ ..] => (rest, 8),
        _ => (digits, 10),
    };
    let digits = digits.strip_suffix(b"L").unwrap_or(digits);
    let digits = digits.strip_suffix(b"L").unwrap_or(digits);
    if digits.is_empty() {
        return None;
    }
    let number = digits.iter().try_fold(0i64, |number, digit| {
        let digit = char::from(*digit).to_digit(radix)?;
        let number = number.saturating_mul(i64::from(radix));
        Some(number.saturating_add(i64::from(digit)))
    })?;
    Some(if is_negative { -number } else { number })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::String;
    use std::vec::Vec;

    fn text(text: Text<'_>) -> String {
        String::from_utf8(text.bytes().collect()).unwrap()
    }

    /// The events, and the kinds of findings with their lines.
    fn read(input: &str, kind: Kind) -> (String, Vec<(FindingKind, Option<u32>)>) {
        let mut findings = Vec::new();
        let mut events = Vec::new();
        let mut reader = Reader::new(input.as_bytes(), kind);
        let report = &mut |finding: Finding| findings.push((finding.kind, finding.line));
        while let Some((event, line)) = reader.next(report) {
            let named = |name: Option<Text<'_>>| match name {
                Some(name) => format!("{}@{line}=", text(name)),
                None => String::new(),
            };
            events.push(match event {
                Event::Open(name, Shape::Group) => format!("{}{{", named(name)),
                Event::Open(name, Shape::List) => format!("{}(", named(name)),
                Event::Close => String::from("."),
                Event::Scalar(name, value) => {
                    let value = match value {
                        Value::Text(value) => format!("<{}>", text(value)),
                        Value::Flag(value) => format!("{value}"),
                        Value::Number(value) => format!("{value}"),
                        Value::Other => String::from("?"),
                    };
                    format!("{}{value}", named(name))
                }
            });
        }
        (events.join(" "), findings)
    }

    #[test]
    fn libconfig() {
        for (input, expected) in [
            ("", ""),
            ("a = 1; b: \"x\" c = TRUE,", "a@1=1 b@1=<x> c@1=true"),
            ("a: { b = ( 1, [ ], { c = 1.0; } ) }\n;", "a@1={ b@1=( 1 ( . { c@1=? . . ."),
            ("a =\n\n( 1, );", "a@1=( 1 ."),
        ] {
            let (events, findings) = read(input, Kind::Config);
            assert_eq!(events, expected, "{input:?}");
            assert!(findings.is_empty(), "{input:?}: {findings:?}");
        }
    }

    #[test]
    fn json() {
        let (events, findings) = read(
            " {\"a\": {\"b\": [1, {\"c\": null}]},\n\"d\": \"\\u0041\"}\n",
            Kind::Description,
        );
        assert_eq!(events, "a@1={ b@1=( 1 { c@1=? . . . d@2=<A>");
        assert!(findings.is_empty());
    }

    #[test]
    fn syntax_errors() {
        for (input, line) in [
            ("a = 1;;", 1),
            ("a", 1),
            ("a = ", 1),
            ("a 1", 1),
            ("a = x", 1),
            ("a = 1x", 1),
            ("\"a\" = 1", 1),
            ("1a = 1", 1),
            ("a@b = 1", 1),
            ("a = { b = 1;\n", 2),
            ("a = ( 1 )\n}", 2),
            ("a = ( 1 2 )", 1),
            ("a = ( 1; 2 )", 1),
            ("a = ( , )", 1),
            ("a = { b = 1; )", 1),
            ("a = {\n b = }", 2),
            ("{ a = 1; }", 1),
            ("= 1", 1),
            ("a = 1 $", 1),
            ("a = \"x", 1),
        ] {
            let (_, findings) = read(input, Kind::Config);
            let expected = [(FindingKind::SyntaxError, Some(line))];
            assert_eq!(findings, expected, "{input:?}");
        }
        for (input, line) in [
            ("{", 1),
            ("{\"a\": 1", 1),
            ("{\"a\": 1,}", 1),
            ("{\"a\": 1 \"b\": 2}", 1),
            ("{\"a\": 1; \"b\": 2}", 1),
            ("{\"a\" = 1}", 1),
            ("{a: 1}", 1),
            ("{\"a\": (1)}", 1),
            ("{\"a\": [1,]}", 1),
            ("{}\n{}", 2),
            ("{\n# a\n}", 2),
        ] {
            let (_, findings) = read(input, Kind::Description);
            let expected = [(FindingKind::SyntaxError, Some(line))];
            assert_eq!(findings, expected, "{input:?}");
        }
    }

    #[test]
    fn reading_goes_on_after_an_error() {
        let (events, _) = read("a { b = 1; } c = ; d = 2; ( 3 ) e = {", Kind::Config);
        assert_eq!(events, "a@1={ b@1=1 . c@1=? d@1=2 ( 3 . e@1={ .");
        let (events, _) = read("a = { b = } c = 1;", Kind::Config);
        assert_eq!(events, "a@1={ . c@1=1");
    }

    #[test]
    fn names() {
        let input = "a = 1;\nb = { a = 1; };\nc = ( { a = 1; }, { a = 1;\na = 2; } );\na = 3;";
        let (_, findings) = read(input, Kind::Config);
        let repeated = FindingKind::NameRepeated;
        assert_eq!(findings, [(repeated, Some(4)), (repeated, Some(5))]);
        let (_, findings) = read("rev-1.0 = { }; A = 1; a = 1;", Kind::Config);
        assert_eq!(findings, [(FindingKind::NameWithDot, Some(1))]);
        let (_, findings) = read("{\"a\": 1, \"\\u0061\": 1}", Kind::Description);
        assert_eq!(findings, [(repeated, Some(1))]);
        // Names in quotes are an error in libconfig, and are not compared.
        let (events, findings) = read("\"a\" = 1;\n\"a\" = 2;", Kind::Config);
        assert_eq!(events, "a@1=1 a@2=2");
        assert_eq!(findings, [(FindingKind::SyntaxError, Some(1))]);
    }

    #[test]
    fn many_names() {
        let names = |count: usize| -> String {
            (0..count).map(|index| format!("n{index} = 1;\n")).collect()
        };
        assert!(read(&names(MAX_NAMES), Kind::Config).1.is_empty());
        let (events, findings) = read(&names(MAX_NAMES + 3), Kind::Config);
        assert_eq!(findings, [(FindingKind::TooManyNames, Some(129))]);
        assert!(events.ends_with("n130@131=1"));
        // Names of closed groups do not count.
        let groups = format!("a = {{ {} }}; b = {{ {} }};", names(100), names(100));
        assert!(read(&groups, Kind::Config).1.is_empty());
    }

    #[test]
    fn depth() {
        let nested = |depth: usize| {
            format!("a = {}{}; b = 1;", "( ".repeat(depth), ") ".repeat(depth))
        };
        assert!(read(&nested(MAX_DEPTH), Kind::Config).1.is_empty());
        for depth in [MAX_DEPTH + 1, MAX_DEPTH + 20] {
            let (events, findings) = read(&nested(depth), Kind::Config);
            assert_eq!(findings, [(FindingKind::TooDeep, Some(1))]);
            assert_eq!(events.matches('(').count(), MAX_DEPTH);
            assert!(events.ends_with(". b@1=1"));
        }
        // Without an end.
        let (events, _) = read(&format!("a = {}", "(".repeat(50)), Kind::Config);
        assert_eq!(events.matches('.').count(), MAX_DEPTH);
    }

    #[test]
    fn includes() {
        let input = "@include \"x.cfg\"\na = 1;";
        for kind in [Kind::Config, Kind::Description] {
            let (events, findings) = read(input, kind);
            assert_eq!(events, "a@2=1");
            assert_eq!(findings, [(FindingKind::IncludeNotFollowed, Some(1))]);
        }
        assert_eq!(read("@include x", Kind::Config).1.len(), 2);
        // The bracket still closes the group.
        let (events, findings) = read("a = { @include }; b = 1;", Kind::Config);
        assert_eq!(events, "a@1={ . b@1=1");
        assert_eq!(findings.len(), 2);
    }

    #[test]
    fn numbers() {
        for (word, expected) in [
            ("0", Some(0)),
            ("-12", Some(-12)),
            ("+12L", Some(12)),
            ("0x1fLL", Some(31)),
            ("0b101", Some(5)),
            ("0o17", Some(15)),
            ("0q17", Some(15)),
            ("017", Some(17)),
            ("9223372036854775807", Some(i64::MAX)),
            ("99999999999999999999", Some(i64::MAX)),
            ("", None),
            ("-", None),
            ("0x", None),
            ("L", None),
            ("08x", None),
            ("1.0", None),
        ] {
            assert_eq!(integer(word.as_bytes()), expected, "{word}");
        }
        for word in ["1.0", "-.5", "1e3", "2.5E-3"] {
            assert!(matches!(scalar(word.as_bytes()), Some(Value::Other)), "{word}");
        }
        for word in ["yes", "e", ".", "-", "1.0x", "1.0.0", "1-2", "1e", "nan"] {
            assert!(scalar(word.as_bytes()).is_none(), "{word}");
        }
    }
}
