//! Splits the input into names, values and punctuation.

use crate::text::{comment_length, Style, Text};

#[derive(Clone, Copy)]
pub(crate) enum Token<'a> {
    /// Letters, digits and a few signs without quotes: a name, a number, `true`.
    Word(&'a [u8]),
    Quoted(Text<'a>),
    /// One of `{}[]();,=:`.
    Sign(u8),
    /// `@include`
    Include,
    /// Neither format allows it here.
    Bad,
    End,
}

/// Reads the input once from front to back. A copy can go back by one token.
#[derive(Clone)]
pub(crate) struct Lexer<'a> {
    rest: &'a [u8],
    line: u32,
    /// `Json`, or `Libconfig`.
    style: Style,
}

const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0C)
}

/// The dot is for numbers, and for names that have one by mistake. `@` is for
/// parts that a build system replaces.
const fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'*' | b'.' | b'+' | b'@')
}

impl<'a> Lexer<'a> {
    pub(crate) const fn new(text: &'a [u8], style: Style) -> Self {
        Self {
            rest: text,
            line: 1,
            style,
        }
    }

    /// The next token and the line where it starts.
    pub(crate) fn next(&mut self) -> (Token<'a>, u32) {
        self.skip_blank();
        let line = self.line;
        let Some(first) = self.rest.first() else {
            return (Token::End, line);
        };
        let token = match *first {
            b'{' | b'}' | b'[' | b']' | b'(' | b')' | b';' | b',' | b'=' | b':' => {
                self.take(1);
                Token::Sign(*first)
            }
            b'"' => self.quoted(),
            byte if is_word(byte) => {
                let length = self.rest.iter().position(|byte| !is_word(*byte));
                let word = self.take(length.unwrap_or(self.rest.len()));
                if word == b"@include" {
                    Token::Include
                } else {
                    Token::Word(word)
                }
            }
            b'/' if self.rest.starts_with(b"/*") => {
                // A comment without an end, or one in JSON.
                self.take(comment_length(self.rest).unwrap_or(self.rest.len()));
                Token::Bad
            }
            _ => {
                self.take(comment_length(self.rest).unwrap_or(1));
                Token::Bad
            }
        };
        (token, line)
    }

    /// Removes bytes from the front and counts the lines.
    fn take(&mut self, length: usize) -> &'a [u8] {
        let (taken, rest) = self
            .rest
            .split_at_checked(length)
            .unwrap_or((self.rest, &[]));
        for byte in taken {
            if *byte == b'\n' {
                self.line = self.line.saturating_add(1);
            }
        }
        self.rest = rest;
        taken
    }

    /// Skips white space, and comments where the format has them.
    fn skip_blank(&mut self) {
        loop {
            let length = self.rest.iter().position(|byte| !is_blank(*byte));
            self.take(length.unwrap_or(self.rest.len()));
            if self.style == Style::Json {
                return;
            }
            let Some(length) = comment_length(self.rest) else {
                return;
            };
            self.take(length);
        }
    }

    /// `rest` starts with a quote. Strings of libconfig that follow each other are
    /// one value.
    fn quoted(&mut self) -> Token<'a> {
        let start = self.rest;
        loop {
            let Some(length) = string_length(self.rest) else {
                self.take(self.rest.len());
                return Token::Bad;
            };
            self.take(length);
            let used = start.len().saturating_sub(self.rest.len());
            if self.style == Style::Libconfig {
                self.skip_blank();
                if self.rest.first() == Some(&b'"') {
                    continue;
                }
            }
            let raw = start.get(..used).unwrap_or(start);
            return Token::Quoted(Text::new(raw, self.style));
        }
    }
}

/// Length of the string at the start of `text`, with both quotes.
fn string_length(text: &[u8]) -> Option<usize> {
    let mut is_escaped = false;
    let inner = text.get(1..)?;
    let end = inner.iter().position(|byte| {
        let is_end = *byte == b'"' && !is_escaped;
        is_escaped = *byte == b'\\' && !is_escaped;
        is_end
    })?;
    end.checked_add(2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::String;
    use std::vec::Vec;

    /// Tokens with their lines, separated by blanks.
    fn tokens(text: &str, style: Style) -> String {
        let mut lexer = Lexer::new(text.as_bytes(), style);
        let mut tokens = Vec::new();
        loop {
            let (token, line) = lexer.next();
            let token = match token {
                Token::Word(word) => String::from_utf8(word.to_vec()).unwrap(),
                Token::Quoted(text) => {
                    format!("<{}>", String::from_utf8(text.bytes().collect()).unwrap())
                }
                Token::Sign(sign) => String::from(char::from(sign)),
                Token::Include => String::from("include"),
                Token::Bad => String::from("bad"),
                Token::End => return tokens.join(" "),
            };
            tokens.push(format!("{token}@{line}"));
        }
    }

    #[test]
    fn libconfig() {
        for (text, expected) in [
            ("", ""),
            (" \r\n", ""),
            ("a=1;", "a@1 =@1 1@1 ;@1"),
            ("a-b_c* : 0x1F\nd", "a-b_c*@1 :@1 0x1F@1 d@2"),
            ("# x\na // y\n/* \n */ b", "a@2 b@4"),
            ("a\"b c\"", "a@1 <b c>@1"),
            ("\"a\n\" # c\n\"b\" x", "<a\nb>@1 x@3"),
            ("\"a\\\"\" ;", "<a\">@1 ;@1"),
            ("@include \"x\"", "include@1 <x>@1"),
            ("@@A@@", "@@A@@@1"),
            ("a \"b", "a@1 bad@1"),
            ("a /* b", "a@1 bad@1"),
            ("\"a\" /* b", "<a>@1 bad@1"),
            ("a / b $", "a@1 bad@1 b@1 bad@1"),
        ] {
            assert_eq!(tokens(text, Style::Libconfig), expected, "{text:?}");
        }
    }

    #[test]
    fn json() {
        for (text, expected) in [
            ("{\"a\": -1.5}", "{@1 <a>@1 :@1 -1.5@1 }@1"),
            ("\"a\" \"b\"", "<a>@1 <b>@1"),
            ("1 # x\n2 /* y */ 3 // z", "1@1 bad@1 2@2 bad@2 3@2 bad@2"),
        ] {
            assert_eq!(tokens(text, Style::Json), expected, "{text:?}");
        }
    }
}
