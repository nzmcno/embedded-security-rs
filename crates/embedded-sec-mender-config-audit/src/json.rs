//! A strict JSON reader (RFC 8259) that gives one event after the other.
//!
//! It keeps a fixed state, does not call itself, and stops at the first error.

use crate::text::Text;
use core::str;

/// Objects and lists inside of each other, the outermost included.
pub(crate) const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy)]
pub(crate) enum Event<'a> {
    /// The name of a member of an object. Its value follows.
    Name(Text<'a>),
    /// An object or a list begins.
    Open { is_object: bool },
    /// The innermost object or list ends.
    Close,
    /// Any other value.
    Scalar(Scalar<'a>),
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Scalar<'a> {
    Null,
    Flag(bool),
    Number(Number),
    Text(Text<'a>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Number {
    /// The value without its fraction. `None` if it is too large.
    pub(crate) value: Option<i64>,
    /// `false` if it is written with a fraction or an exponent, also for `1.0`.
    pub(crate) is_whole: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Problem {
    Syntax,
    TooDeep,
}

/// What may come next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Value,
    /// A value or the end of the list.
    FirstValue,
    Name,
    /// A name or the end of the object.
    FirstName,
    Colon,
    CommaOrEnd,
    /// Nothing but white space.
    Done,
}

/// A list in a text that was read before, to be read again.
#[derive(Debug, Clone, Copy)]
pub(crate) struct List<'a> {
    /// Begins with `[`. The end of the list may be followed by anything.
    text: &'a [u8],
    line: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    text: &'a [u8],
    position: usize,
    line: u32,
    /// One bit for each open level, the innermost one last: 1 for an object.
    objects: u32,
    depth: usize,
    state: State,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(text: &'a [u8]) -> Self {
        Self {
            text,
            position: 0,
            line: 1,
            objects: 0,
            depth: 0,
            state: State::Value,
        }
    }

    /// Line of the last event or problem, counted from 1.
    pub(crate) const fn line(&self) -> u32 {
        self.line
    }

    /// Number of open objects and lists after the last event.
    pub(crate) const fn depth(&self) -> usize {
        self.depth
    }

    /// What was not read, for a text with a problem.
    pub(crate) fn rest(&self) -> &'a [u8] {
        self.text.get(self.position..).unwrap_or_default()
    }

    /// The list that the last event has opened.
    pub(crate) fn list(&self) -> List<'a> {
        let start = self.position.saturating_sub(1);
        List {
            text: self.text.get(start..).unwrap_or_default(),
            line: self.line,
        }
    }

    /// The next event, or `None` at the end of the text.
    pub(crate) fn read(&mut self) -> Result<Option<Event<'a>>, Problem> {
        loop {
            self.skip_space();
            let is_in_object = self.objects & 1 == 1;
            match (self.state, self.text.get(self.position).copied()) {
                (State::Done, None) => return Ok(None),
                (State::Colon, Some(b':')) => self.advance(State::Value),
                (State::CommaOrEnd, Some(b',')) if is_in_object => self.advance(State::Name),
                (State::CommaOrEnd, Some(b',')) => self.advance(State::Value),
                (State::CommaOrEnd | State::FirstName, Some(b'}')) if is_in_object => {
                    return Ok(Some(self.close()));
                }
                (State::CommaOrEnd | State::FirstValue, Some(b']')) if !is_in_object => {
                    return Ok(Some(self.close()));
                }
                (State::Name | State::FirstName, Some(b'"')) => {
                    let name = self.string()?;
                    self.state = State::Colon;
                    return Ok(Some(Event::Name(name)));
                }
                (State::Value | State::FirstValue, Some(first)) => {
                    return self.value(first).map(Some);
                }
                _ => return Err(Problem::Syntax),
            }
        }
    }

    fn skip_space(&mut self) {
        while let Some(byte) = self.text.get(self.position) {
            match byte {
                b'\n' => self.line = self.line.saturating_add(1),
                b' ' | b'\t' | b'\r' => {}
                _ => break,
            }
            self.position += 1;
        }
    }

    /// Skips one byte.
    fn advance(&mut self, state: State) {
        self.position += 1;
        self.state = state;
    }

    fn close(&mut self) -> Event<'a> {
        self.objects >>= 1;
        self.depth = self.depth.saturating_sub(1);
        self.advance(self.state_after_value());
        Event::Close
    }

    const fn state_after_value(&self) -> State {
        if self.depth == 0 {
            State::Done
        } else {
            State::CommaOrEnd
        }
    }

    fn value(&mut self, first: u8) -> Result<Event<'a>, Problem> {
        let scalar = match first {
            b'{' | b'[' => {
                if self.depth >= MAX_DEPTH {
                    return Err(Problem::TooDeep);
                }
                let is_object = first == b'{';
                self.objects = (self.objects << 1) | u32::from(is_object);
                self.depth += 1;
                self.advance(if is_object {
                    State::FirstName
                } else {
                    State::FirstValue
                });
                return Ok(Event::Open { is_object });
            }
            b'"' => Scalar::Text(self.string()?),
            b't' => self.word("true", Scalar::Flag(true))?,
            b'f' => self.word("false", Scalar::Flag(false))?,
            b'n' => self.word("null", Scalar::Null)?,
            b'-' | b'0'..=b'9' => Scalar::Number(self.number()?),
            _ => return Err(Problem::Syntax),
        };
        self.state = self.state_after_value();
        Ok(Event::Scalar(scalar))
    }

    fn word(&mut self, word: &str, scalar: Scalar<'a>) -> Result<Scalar<'a>, Problem> {
        if !self.rest().starts_with(word.as_bytes()) {
            return Err(Problem::Syntax);
        }
        self.position += word.len();
        Ok(scalar)
    }

    /// A string, from its first quote on.
    fn string(&mut self) -> Result<Text<'a>, Problem> {
        let start = self.position + 1;
        let mut end = start;
        loop {
            match self.text.get(end) {
                Some(b'"') => break,
                // The character after it can be a quote.
                Some(b'\\') => end += 2,
                Some(0x20..) => end += 1,
                _ => return Err(Problem::Syntax),
            }
        }
        let raw = self
            .text
            .get(start..end)
            .and_then(|raw| str::from_utf8(raw).ok())
            .filter(|raw| has_valid_escapes(raw))
            .ok_or(Problem::Syntax)?;
        self.position = end + 1;
        Ok(Text::new(raw))
    }

    fn number(&mut self) -> Result<Number, Problem> {
        let rest = self.rest();
        let length = rest
            .iter()
            .take_while(|&&byte| matches!(byte, b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E'))
            .count();
        let number = rest
            .get(..length)
            .and_then(|number| str::from_utf8(number).ok())
            .and_then(parse_number)
            .ok_or(Problem::Syntax)?;
        self.position += length;
        Ok(number)
    }
}

impl<'a> List<'a> {
    fn reader(self) -> Reader<'a> {
        Reader {
            line: self.line,
            ..Reader::new(self.text)
        }
    }

    /// The strings of the list, with their lines. Skips everything else.
    pub(crate) fn texts(self) -> impl Iterator<Item = (Text<'a>, u32)> + 'a {
        let mut reader = self.reader();
        core::iter::from_fn(move || loop {
            if let Event::Scalar(Scalar::Text(text)) = reader.read().ok()?? {
                if reader.depth() == 1 {
                    return Some((text, reader.line()));
                }
            }
        })
    }

    /// The events of the list. It ends at an error, at the latest after the list.
    pub(crate) fn events(self) -> impl Iterator<Item = (Event<'a>, usize, u32)> + 'a {
        let mut reader = self.reader();
        core::iter::from_fn(move || {
            let event = reader.read().ok()??;
            Some((event, reader.depth(), reader.line()))
        })
    }
}

/// Checks the text between the quotes. Half a surrogate pair is an error.
fn has_valid_escapes(raw: &str) -> bool {
    let mut rest = raw.as_bytes();
    let mut needs_low_surrogate = false;
    while let Some((&first, after)) = rest.split_first() {
        rest = after;
        let unit = if first == b'\\' {
            let Some((&kind, after)) = rest.split_first() else {
                return false;
            };
            rest = after;
            match kind {
                b'u' => {
                    let Some((digits, after)) = rest.split_first_chunk::<4>() else {
                        return false;
                    };
                    let Some(unit) = hexadecimal(digits) else {
                        return false;
                    };
                    rest = after;
                    unit
                }
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => 0,
                _ => return false,
            }
        } else {
            0
        };
        if matches!(unit, 0xDC00..=0xDFFF) != needs_low_surrogate {
            return false;
        }
        needs_low_surrogate = matches!(unit, 0xD800..=0xDBFF);
    }
    !needs_low_surrogate
}

fn hexadecimal(digits: &[u8; 4]) -> Option<u32> {
    let mut value = 0;
    for digit in digits {
        value = (value << 4) | char::from(*digit).to_digit(16)?;
    }
    Some(value)
}

fn parse_number(text: &str) -> Option<Number> {
    let (whole, after_whole) = split_digits(text.strip_prefix('-').unwrap_or(text));
    if whole.is_empty() || (whole.len() > 1 && whole.starts_with('0')) {
        return None;
    }
    let mut rest = after_whole;
    if let Some(fraction) = rest.strip_prefix('.') {
        let (digits, after) = split_digits(fraction);
        if digits.is_empty() {
            return None;
        }
        rest = after;
    }
    if let Some(exponent) = rest.strip_prefix(['e', 'E']) {
        let (digits, after) = split_digits(exponent.strip_prefix(['+', '-']).unwrap_or(exponent));
        if digits.is_empty() {
            return None;
        }
        rest = after;
    }
    if !rest.is_empty() {
        return None;
    }
    let is_whole = after_whole.is_empty();
    let value = if is_whole {
        text.parse().ok()
    } else {
        // Far below the largest `i64`, so the conversion only cuts the fraction.
        text.parse::<f64>()
            .ok()
            .filter(|value| (-1e18..1e18).contains(value))
            .map(|value| value as i64)
    };
    Some(Number { value, is_whole })
}

/// The digits at the start, and the rest.
fn split_digits(text: &str) -> (&str, &str) {
    let length = text.bytes().take_while(u8::is_ascii_digit).count();
    text.split_at_checked(length).unwrap_or((text, ""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::String;
    use std::vec::Vec;

    /// All events in short form, then the problem, if there is one.
    fn events(text: &[u8]) -> String {
        let mut reader = Reader::new(text);
        let mut output = Vec::new();
        loop {
            let event = match reader.read() {
                Ok(Some(event)) => event,
                Ok(None) => break,
                Err(problem) => {
                    output.push(format!("{problem:?}@{}", reader.line()));
                    break;
                }
            };
            output.push(match event {
                Event::Name(name) => format!("{}:", name.chars().collect::<String>()),
                Event::Open { is_object: true } => String::from("{"),
                Event::Open { is_object: false } => String::from("["),
                Event::Close => String::from("end"),
                Event::Scalar(Scalar::Null) => String::from("null"),
                Event::Scalar(Scalar::Flag(flag)) => format!("{flag}"),
                Event::Scalar(Scalar::Number(number)) => format!("{:?}", number.value),
                Event::Scalar(Scalar::Text(text)) => {
                    format!("'{}'", text.chars().collect::<String>())
                }
            });
        }
        output.join(" ")
    }

    #[test]
    fn valid_texts() {
        assert_eq!(events(b"{}"), "{ end");
        assert_eq!(events(b" [ ] \n"), "[ end");
        assert_eq!(
            events(b"{\"a\": [1, {\"b\":true}, null],\r\n\"\\u0063\" : \"\\\"\"}"),
            "{ a: [ Some(1) { b: true end null end c: '\"' end"
        );
        assert_eq!(events(b"false"), "false");
    }

    #[test]
    fn damaged_texts() {
        for (text, expected) in [
            ("", "Syntax@1"),
            ("\n\n", "Syntax@3"),
            ("{", "{ Syntax@1"),
            ("{,", "{ Syntax@1"),
            ("{]", "{ Syntax@1"),
            ("[}", "[ Syntax@1"),
            ("{\"a\" 1}", "{ a: Syntax@1"),
            ("{\"a\":}", "{ a: Syntax@1"),
            ("{\"a\":1,\n}", "{ a: Some(1) Syntax@2"),
            ("[1,]", "[ Some(1) Syntax@1"),
            ("[1 2]", "[ Some(1) Syntax@1"),
            ("{a:1}", "{ Syntax@1"),
            ("{'a':1}", "{ Syntax@1"),
            ("{}\n{}", "{ end Syntax@2"),
            ("{ // x\n}", "{ Syntax@1"),
            ("[trux]", "[ Syntax@1"),
            ("[truex]", "[ true Syntax@1"),
            ("\"a", "Syntax@1"),
            ("\"a\\", "Syntax@1"),
            ("\"a\nb\"", "Syntax@1"),
            ("\"\\x\"", "Syntax@1"),
            ("\"\\u12g4\"", "Syntax@1"),
            ("\"\\u123\"", "Syntax@1"),
            ("\"\\ud800\"", "Syntax@1"),
            ("\"\\ud800a\"", "Syntax@1"),
            ("\"\\udc00\"", "Syntax@1"),
        ] {
            assert_eq!(events(text.as_bytes()), expected, "{text:?}");
        }
        assert_eq!(events(b"\"\xFF\""), "Syntax@1");
        assert_eq!(events(b"\"\\ud83d\\ude00\""), "'\u{1F600}'");
    }

    #[test]
    fn depth_is_limited() {
        let nested = |depth: usize| "[".repeat(depth) + &"]".repeat(depth);
        assert!(!events(nested(MAX_DEPTH).as_bytes()).contains("TooDeep"));
        assert!(events(nested(MAX_DEPTH + 1).as_bytes()).ends_with("TooDeep@1"));
        // Lists do not disturb what is known about the objects around them.
        assert_eq!(events(b"{\"a\":[[]]}"), "{ a: [ [ end end end");
    }

    #[test]
    fn numbers() {
        let whole = |value| Some(Number { value: Some(value), is_whole: true });
        let other = |value| Some(Number { value, is_whole: false });
        assert_eq!(parse_number("0"), whole(0));
        assert_eq!(parse_number("-5"), whole(-5));
        assert_eq!(parse_number("1800"), whole(1800));
        assert_eq!(parse_number("1800.0"), other(Some(1800)));
        assert_eq!(parse_number("1.8e3"), other(Some(1800)));
        assert_eq!(parse_number("15e-1"), other(Some(1)));
        assert_eq!(parse_number("1E+2"), other(Some(100)));
        assert_eq!(parse_number("1e99"), other(None));
        assert_eq!(
            parse_number("99999999999999999999"),
            Some(Number {
                value: None,
                is_whole: true
            })
        );
        for text in ["", "-", "01", "-01", "+1", ".5", "1.", "1e", "1e+", "1-2", "1.2.3", "--1"] {
            assert_eq!(parse_number(text), None, "{text}");
        }
    }

    #[test]
    fn lists_are_read_again() {
        let mut reader = Reader::new(b"{\n\"a\":\n[\"b\", [\"c\"], 1,\n\"d\"], \"e\": \"f\"}");
        for _ in 0..3 {
            assert!(reader.read().is_ok());
        }
        let texts: Vec<_> = reader
            .list()
            .texts()
            .map(|(text, line)| (text.chars().collect::<String>(), line))
            .collect();
        assert_eq!(texts, [(String::from("b"), 3), (String::from("d"), 4)]);
        let depths: Vec<_> = reader.list().events().map(|(_, depth, _)| depth).collect();
        assert_eq!(depths, [1, 1, 2, 2, 1, 1, 1, 0]);
    }
}
