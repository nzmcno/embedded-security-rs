//! Characters, strings and tokens, split the way lighttpd splits them.
//!
//! None of these types has a `Debug` that could print the input.

use core::net::IpAddr;

pub(crate) const UTF8_MARK: &[u8] = b"\xEF\xBB\xBF";

/// Whether a text is UTF-16: it has the mark, or it is mostly ASCII in two bytes.
pub(crate) fn is_utf16(text: &[u8]) -> bool {
    text.starts_with(&[0xFF, 0xFE])
        || text.starts_with(&[0xFE, 0xFF])
        || matches!(text, [0, first, 0, second, ..] if *first != 0 && *second != 0)
        || matches!(text, [first, 0, second, 0, ..] if *first != 0 && *second != 0)
}

/// Length of a character at the start of `rest` that is invisible, changes the
/// direction of the text or controls a terminal.
pub(crate) fn misleading(rest: &[u8]) -> Option<usize> {
    match rest {
        [0x01..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F | 0x7F, ..] => Some(1),
        // U+0080 to U+009F and U+00AD.
        [0xC2, 0x80..=0x9F | 0xAD, ..] => Some(2),
        // U+061C.
        [0xD8, 0x9C, ..] => Some(2),
        // U+200B to U+200F, U+2028 to U+202E, U+2060 to U+206F.
        [0xE2, 0x80, 0x8B..=0x8F | 0xA8..=0xAE, ..] | [0xE2, 0x81, 0xA0..=0xAF, ..] => Some(3),
        // U+FEFF.
        [0xEF, 0xBB, 0xBF, ..] => Some(3),
        _ => None,
    }
}

/// The inside of a string, without the quotes.
#[derive(Clone, Copy)]
pub(crate) struct Str<'a> {
    raw: &'a [u8],
}

impl<'a> Str<'a> {
    pub(crate) const fn new(raw: &'a [u8]) -> Self {
        Self { raw }
    }

    /// The text as it stands in the file. The same as the value unless there is a
    /// backslash.
    pub(crate) const fn raw(self) -> &'a [u8] {
        self.raw
    }

    /// The bytes of the value: `\"` stands for `"`, every other backslash for
    /// itself.
    pub(crate) const fn bytes(self) -> Bytes<'a> {
        Bytes { rest: self.raw }
    }

    pub(crate) const fn is_blank(self) -> bool {
        self.raw.is_empty()
    }

    pub(crate) fn is(self, other: &str) -> bool {
        self.bytes().eq(other.bytes())
    }

    pub(crate) fn is_ignoring_case(self, other: &str) -> bool {
        self.same_ignoring_case(Str::new(other.as_bytes()))
    }

    pub(crate) fn same_ignoring_case(self, other: Str<'_>) -> bool {
        self.bytes()
            .map(|byte| byte.to_ascii_lowercase())
            .eq(other.bytes().map(|byte| byte.to_ascii_lowercase()))
    }

    pub(crate) fn starts_with(self, prefix: Str<'_>) -> bool {
        let mut bytes = self.bytes();
        prefix.bytes().all(|byte| bytes.next() == Some(byte))
    }

    /// Whether `part`, which has no quotes and is in lower case, occurs in the text.
    pub(crate) fn has(self, part: &str) -> bool {
        self.raw
            .windows(part.len().max(1))
            .any(|window| window.eq_ignore_ascii_case(part.as_bytes()))
    }

    /// The words between commas, colons and blanks.
    pub(crate) fn words(self) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.raw
            .split(|byte| matches!(byte, b',' | b':' | b' ' | b'\t'))
            .filter(|word| !word.is_empty())
    }

    pub(crate) fn number(self) -> Option<u64> {
        number(self.raw)
    }

    pub(crate) fn address(self) -> Option<IpAddr> {
        address(self.raw)
    }
}

/// Decimal digits only.
pub(crate) fn number(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0_u64, |value, byte| {
        let digit = byte.checked_sub(b'0').filter(|digit| *digit <= 9)?;
        value.checked_mul(10)?.checked_add(u64::from(digit))
    })
}

/// An address, IPv6 with or without brackets.
pub(crate) fn address(text: &[u8]) -> Option<IpAddr> {
    let inner = text
        .strip_prefix(b"[")
        .and_then(|rest| rest.strip_suffix(b"]"));
    let has_brackets = inner.is_some();
    let address: IpAddr = core::str::from_utf8(inner.unwrap_or(text)).ok()?.parse().ok()?;
    (address.is_ipv6() || !has_brackets).then_some(address)
}

/// Iterator over the value of a [`Str`].
#[derive(Clone)]
pub(crate) struct Bytes<'a> {
    rest: &'a [u8],
}

impl Iterator for Bytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let (first, rest) = self.rest.split_first()?;
        self.rest = rest;
        if *first == b'\\' {
            if let Some((b'"', after)) = rest.split_first() {
                self.rest = after;
                return Some(b'"');
            }
        }
        Some(*first)
    }
}

/// How a condition compares.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operator {
    Equal,
    NotEqual,
    Matches,
    NotMatches,
    StartsWith,
    EndsWith,
    /// Only as the opposite of `=^` in an `else`.
    NotStartsWith,
    /// Only as the opposite of `=$` in an `else`.
    NotEndsWith,
}

#[derive(Clone, Copy)]
pub(crate) enum Token<'a> {
    Key(&'a [u8]),
    Text(Str<'a>),
    /// `None` if it does not fit into 64 bits.
    Integer(Option<u64>),
    Assign,
    Append,
    Replace,
    Compare(Operator),
    Dollar,
    /// `HTTP`, `SERVER` or `REQUEST_HEADER` after a `$`.
    Object(&'a [u8]),
    OpenBracket,
    CloseBracket,
    OpenBrace,
    CloseBrace,
    OpenList,
    CloseList,
    Comma,
    Arrow,
    Plus,
    Include,
    IncludeShell,
    Global,
    Else,
    EndOfLine,
    /// End of the text.
    End,
    /// A string without an end. The lexer is at the end of the text then.
    OpenString,
    /// A NUL byte. The lexer is at the end of the text then.
    Nul,
    /// A character that is not allowed here.
    Bad,
}

/// Reads one token after the other.
#[derive(Clone, Copy)]
pub(crate) struct Lexer<'a> {
    text: &'a [u8],
    offset: usize,
    line: u32,
    /// Open parentheses.
    depth: u32,
    is_condition: bool,
}

impl<'a> Lexer<'a> {
    pub(crate) fn new(text: &'a [u8]) -> Self {
        let offset = if text.starts_with(UTF8_MARK) {
            UTF8_MARK.len()
        } else {
            0
        };
        Self {
            text,
            offset,
            line: 1,
            depth: 0,
            is_condition: false,
        }
    }

    /// Bytes read so far.
    pub(crate) const fn position(&self) -> usize {
        self.offset
    }

    /// Line of the next token.
    pub(crate) fn line(mut self) -> u32 {
        while let Some(&byte) = self.text.get(self.offset) {
            match byte {
                b' ' | b'\t' => self.offset += 1,
                b'\r' | b'\n' if self.depth > 0 => self.line_end(),
                b'#' if self.depth > 0 => self.comment(),
                _ => break,
            }
        }
        self.line
    }

    /// Leaves parentheses and conditions, to go on after an error.
    pub(crate) fn reset(&mut self) {
        self.depth = 0;
        self.is_condition = false;
    }

    /// One line end: `\n`, `\r` or `\r\n`.
    fn line_end(&mut self) {
        let is_pair = self.at(0) == Some(b'\r') && self.at(1) == Some(b'\n');
        self.offset += 1 + usize::from(is_pair);
        self.line = self.line.saturating_add(1);
    }

    /// Goes to the end of the line. A NUL byte ends the whole text here, too.
    fn comment(&mut self) {
        while self
            .at(0)
            .is_some_and(|byte| !matches!(byte, b'\r' | b'\n' | 0))
        {
            self.offset += 1;
        }
    }

    /// Byte at a distance from here.
    fn at(&self, distance: usize) -> Option<u8> {
        self.text
            .get(self.offset.checked_add(distance)?)
            .copied()
    }

    /// Steps over `len` bytes, which have to be there.
    fn step(&mut self, len: usize, token: Token<'a>) -> Token<'a> {
        self.offset += len;
        token
    }

    /// Takes all bytes that fit.
    fn run(&mut self, fits: impl Fn(u8) -> bool) -> &'a [u8] {
        let start = self.offset;
        while self.at(0).is_some_and(&fits) {
            self.offset += 1;
        }
        self.text.get(start..self.offset).unwrap_or_default()
    }

    pub(crate) fn token(&mut self) -> Token<'a> {
        loop {
            let Some(byte) = self.at(0) else {
                return Token::End;
            };
            return match byte {
                b' ' | b'\t' => {
                    self.offset += 1;
                    continue;
                }
                b'#' => {
                    self.comment();
                    continue;
                }
                b'\r' | b'\n' => {
                    self.line_end();
                    if self.depth > 0 {
                        continue;
                    }
                    Token::EndOfLine
                }
                b',' => {
                    self.offset += 1;
                    if self.depth == 0 {
                        continue;
                    }
                    Token::Comma
                }
                0 => {
                    self.offset = self.text.len();
                    Token::Nul
                }
                b'"' => self.string(),
                b'(' => {
                    self.depth = self.depth.saturating_add(1);
                    self.step(1, Token::OpenList)
                }
                b')' if self.depth > 0 => {
                    self.depth -= 1;
                    self.step(1, Token::CloseList)
                }
                b'{' => self.step(1, Token::OpenBrace),
                b'}' => self.step(1, Token::CloseBrace),
                b'[' => self.step(1, Token::OpenBracket),
                b']' => self.step(1, Token::CloseBracket),
                b'$' => {
                    self.is_condition = true;
                    self.step(1, Token::Dollar)
                }
                b'+' if self.at(1) == Some(b'=') => self.step(2, Token::Append),
                b'+' => self.step(1, Token::Plus),
                b':' if self.at(1) == Some(b'=') => self.step(2, Token::Replace),
                b'=' if self.depth > 0 => {
                    if self.at(1) == Some(b'>') {
                        self.step(2, Token::Arrow)
                    } else {
                        self.step(1, Token::Bad)
                    }
                }
                b'=' | b'!' if self.is_condition => self.operator(byte),
                b'=' => self.step(1, Token::Assign),
                b'0'..=b'9' => Token::Integer(number(self.run(|byte| byte.is_ascii_digit()))),
                _ if self.is_condition && (byte.is_ascii_alphabetic() || byte == b'_') => {
                    Token::Object(self.run(|byte| byte.is_ascii_alphabetic() || byte == b'_'))
                }
                _ if is_name(byte) => match self.run(is_name) {
                    // lighttpd steps over `if` before a condition.
                    b"if" => continue,
                    b"include" => Token::Include,
                    b"include_shell" => Token::IncludeShell,
                    b"global" => Token::Global,
                    b"else" | b"elif" | b"elsif" | b"elseif" => Token::Else,
                    name => Token::Key(name),
                },
                // A blank that does not break lines.
                0xC2 if self.at(1) == Some(0xA0) => {
                    self.offset += 2;
                    continue;
                }
                _ => self.step(1, Token::Bad),
            };
        }
    }

    fn operator(&mut self, first: u8) -> Token<'a> {
        let operator = match (first, self.at(1)) {
            (b'=', Some(b'=')) => Operator::Equal,
            (b'=', Some(b'~')) => Operator::Matches,
            (b'=', Some(b'^')) => Operator::StartsWith,
            (b'=', Some(b'$')) => Operator::EndsWith,
            (b'!', Some(b'=')) => Operator::NotEqual,
            (b'!', Some(b'~')) => Operator::NotMatches,
            _ => return self.step(1, Token::Bad),
        };
        self.is_condition = false;
        self.step(2, Token::Compare(operator))
    }

    fn string(&mut self) -> Token<'a> {
        self.offset += 1;
        let start = self.offset;
        while let Some(byte) = self.at(0) {
            match byte {
                b'"' => {
                    let raw = self.text.get(start..self.offset).unwrap_or_default();
                    return self.step(1, Token::Text(Str::new(raw)));
                }
                b'\\' if self.at(1) == Some(b'"') => self.offset += 2,
                b'\r' | b'\n' => self.line_end(),
                0 => break,
                _ => self.offset += 1,
            }
        }
        self.offset = self.text.len();
        Token::OpenString
    }
}

const fn is_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::{String, ToString};
    use std::vec::Vec;

    /// Tokens as short texts with their lines.
    fn tokens(text: &str) -> Vec<String> {
        let mut lexer = Lexer::new(text.as_bytes());
        let mut list = Vec::new();
        loop {
            let line = lexer.line();
            let token = lexer.token();
            let name = match token {
                Token::Key(name) => format!("key {}", String::from_utf8_lossy(name)),
                Token::Object(name) => format!("object {}", String::from_utf8_lossy(name)),
                Token::Text(text) => {
                    let bytes: Vec<u8> = text.bytes().collect();
                    format!("text {}", String::from_utf8_lossy(&bytes))
                }
                Token::Integer(value) => format!("{value:?}"),
                Token::Assign => "=".to_string(),
                Token::Append => "+=".to_string(),
                Token::Replace => ":=".to_string(),
                Token::Compare(Operator::Equal) => "==".to_string(),
                Token::Compare(Operator::StartsWith) => "=^".to_string(),
                Token::Compare(_) => "compare".to_string(),
                Token::Dollar => "$".to_string(),
                Token::OpenBracket => "[".to_string(),
                Token::CloseBracket => "]".to_string(),
                Token::OpenBrace => "{".to_string(),
                Token::CloseBrace => "}".to_string(),
                Token::OpenList => "(".to_string(),
                Token::CloseList => ")".to_string(),
                Token::Comma => ",".to_string(),
                Token::Arrow => "=>".to_string(),
                Token::Plus => "+".to_string(),
                Token::Include => "include".to_string(),
                Token::IncludeShell => "include_shell".to_string(),
                Token::Global => "global".to_string(),
                Token::Else => "else".to_string(),
                Token::EndOfLine => "eol".to_string(),
                Token::End => return list,
                Token::OpenString => "open".to_string(),
                Token::Nul => "nul".to_string(),
                Token::Bad => "bad".to_string(),
            };
            list.push(format!("{line} {name}"));
        }
    }

    #[test]
    fn statements() {
        assert_eq!(
            tokens("server.port = 80 # x = 1\nbase:=\"a\"+b"),
            [
                "1 key server.port", "1 =", "1 Some(80)", "1 eol", "2 key base", "2 :=",
                "2 text a", "2 +", "2 key b"
            ]
        );
        assert_eq!(
            tokens("a += (\n \"x\" => 1, # c\r\n (2),)\r"),
            [
                "1 key a", "1 +=", "1 (", "2 text x", "2 =>", "2 Some(1)", "2 ,", "3 (",
                "3 Some(2)", "3 )", "3 ,", "3 )", "3 eol"
            ]
        );
    }

    #[test]
    fn conditions() {
        assert_eq!(
            tokens("else if $HTTP[\"url\"] =^ \"/a\" { }"),
            [
                "1 else", "1 $", "1 object HTTP", "1 [", "1 text url", "1 ]", "1 =^",
                "1 text /a", "1 {", "1 }"
            ]
        );
        assert_eq!(tokens("$SERVER = "), ["1 $", "1 object SERVER", "1 bad"]);
    }

    #[test]
    fn strings() {
        assert_eq!(tokens(r#""a\"b\\n""#), [r#"1 text a"b\\n"#]);
        // The second backslash belongs to the quote.
        assert_eq!(tokens(r#""a\\" b"#), ["1 open"]);
        assert_eq!(tokens("\"a\nb\" c"), ["1 text a\nb", "2 key c"]);
        assert_eq!(tokens("\"a\0b\""), ["1 open"]);
        assert_eq!(tokens("a\0b"), ["1 key a", "1 nul"]);
        assert_eq!(tokens("a # x\0\nb"), ["1 key a", "1 nul"]);
    }

    #[test]
    fn characters() {
        assert_eq!(tokens("\u{FEFF}a\u{A0}b"), ["1 key a", "1 key b"]);
        assert_eq!(tokens("a, b"), ["1 key a", "1 key b"]);
        assert_eq!(tokens(") : ;"), ["1 bad", "1 bad", "1 bad"]);
        assert_eq!(tokens("(a = b)"), ["1 (", "1 key a", "1 bad", "1 key b", "1 )"]);
        assert!(is_utf16(b"a\0b\0") && is_utf16(b"\0a\0b") && is_utf16(b"\xFF\xFE"));
        assert!(!is_utf16(b"ab") && !is_utf16(b"\0\0\0\0"));
        assert_eq!(misleading("\u{202E}".as_bytes()), Some(3));
        assert_eq!(misleading(b"\x1B["), Some(1));
        assert_eq!(misleading("\u{A0}".as_bytes()), None);
        assert_eq!(misleading("\u{E4}\t\r\n".as_bytes()), None);
    }

    #[test]
    fn values() {
        let text = Str::new(br#"Ab\"c"#);
        assert!(text.is("Ab\"c") && !text.is("ab\"c") && text.is_ignoring_case("aB\"C"));
        assert!(text.starts_with(Str::new(b"Ab")) && !text.starts_with(Str::new(b"Abc")));
        assert!(Str::new(b"x RC4-md5").has("rc4") && !Str::new(b"rc").has("rc4"));
        assert_eq!(Str::new(b"a:b, c").words().count(), 3);
        assert_eq!(number(b"65535"), Some(65535));
        assert_eq!(number(b"18446744073709551616"), None);
        assert_eq!(number(b"1a"), None);
        assert!(address(b"[::1]").is_some() && address(b"::1").is_some());
        assert!(address(b"[127.0.0.1]").is_none() && address(b"localhost").is_none());
    }
}
