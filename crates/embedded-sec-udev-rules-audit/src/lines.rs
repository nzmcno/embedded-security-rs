//! Lines of a rules file, and rules that go over several lines.

/// The longest rule that is evaluated, continuation lines included.
pub(crate) const MAX_RULE: usize = 4096;

/// How a piece of text ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    LineFeed,
    /// Carriage return and line feed.
    Both,
    /// A carriage return alone.
    CarriageReturn,
    Nul,
    Text,
}

/// Text up to a line break, NUL byte or single carriage return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Piece<'a> {
    pub(crate) bytes: &'a [u8],
    /// Counted from 1. Only line feeds count.
    pub(crate) line: u32,
    pub(crate) end: End,
}

/// The pieces of a text. NUL bytes and single carriage returns end a piece, so that a
/// comment cannot hide a rule.
#[derive(Clone)]
pub(crate) struct Pieces<'a> {
    rest: &'a [u8],
    line: u32,
}

impl<'a> Pieces<'a> {
    pub(crate) const fn new(text: &'a [u8]) -> Self {
        Self {
            rest: text,
            line: 1,
        }
    }
}

impl<'a> Iterator for Pieces<'a> {
    type Item = Piece<'a>;

    fn next(&mut self) -> Option<Piece<'a>> {
        if self.rest.is_empty() {
            return None;
        }
        let found = self
            .rest
            .iter()
            .position(|byte| matches!(byte, b'\n' | b'\r' | 0));
        let length = found.unwrap_or(self.rest.len());
        let (head, tail) = self.rest.split_at_checked(length).unwrap_or_default();
        let (end, skipped) = match tail {
            [] => (End::Text, 0),
            [b'\n', ..] => (End::LineFeed, 1),
            [b'\r', b'\n', ..] => (End::Both, 2),
            [b'\r', ..] => (End::CarriageReturn, 1),
            [_, ..] => (End::Nul, 1),
        };
        let line = self.line;
        if matches!(end, End::LineFeed | End::Both) {
            self.line = self.line.saturating_add(1);
        }
        self.rest = tail.get(skipped..).unwrap_or_default();
        Some(Piece {
            bytes: head,
            line,
            end,
        })
    }
}

/// Holds one rule with its continuation lines.
pub(crate) struct Buffer {
    bytes: [u8; MAX_RULE],
    len: usize,
}

impl Buffer {
    pub(crate) const fn new() -> Self {
        Self {
            bytes: [0; MAX_RULE],
            len: 0,
        }
    }

    pub(crate) fn text(&mut self) -> &mut [u8] {
        self.bytes.get_mut(..self.len).unwrap_or_default()
    }

    /// Returns `false` if the text does not fit.
    fn append(&mut self, text: &[u8]) -> bool {
        let end = self.len.saturating_add(text.len());
        match self.bytes.get_mut(self.len..end) {
            Some(place) => {
                place.copy_from_slice(text);
                self.len = end;
                true
            }
            None => false,
        }
    }
}

/// What is known about the rule in the buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RuleText {
    /// Its first line.
    pub(crate) line: u32,
    pub(crate) too_long: bool,
    /// It ends with a backslash, and the text ends too.
    pub(crate) unfinished: bool,
    /// There is a comment between its lines.
    pub(crate) comment_inside: bool,
}

/// Reads the next rule into the buffer. `None` at the end of the text.
pub(crate) fn next_rule(pieces: &mut Pieces<'_>, buffer: &mut Buffer) -> Option<RuleText> {
    buffer.len = 0;
    let mut rule: Option<RuleText> = None;
    for piece in pieces.by_ref() {
        let text = trim_start(piece.bytes);
        match text.first() {
            Some(b'#') => {
                if let Some(rule) = rule.as_mut() {
                    rule.comment_inside = true;
                }
                continue;
            }
            // Ends a rule that is continued.
            None if rule.is_some() => return rule,
            None => continue,
            Some(_) => {}
        }
        let current = rule.get_or_insert(RuleText {
            line: piece.line,
            too_long: false,
            unfinished: false,
            comment_inside: false,
        });
        let (text, goes_on) = match text.strip_suffix(b"\\") {
            Some(text) => (text, true),
            None => (text, false),
        };
        if !buffer.append(text) {
            current.too_long = true;
        }
        if !goes_on {
            return rule;
        }
    }
    if let Some(rule) = rule.as_mut() {
        rule.unfinished = true;
    }
    rule
}

pub(crate) const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | 0x0B | 0x0C)
}

pub(crate) fn trim_start(mut text: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = text {
        if !is_blank(*first) {
            break;
        }
        text = rest;
    }
    text
}

/// Whether the text can look different from what is read: control characters,
/// unusual blanks, invisible characters, text direction, or no valid UTF-8.
pub(crate) fn is_misleading(text: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(text) else {
        return true;
    };
    text.chars().any(|character| match character {
        ' ' | '\t' => false,
        '\u{AD}'
        | '\u{61C}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2069}'
        | '\u{FEFF}' => true,
        _ => character.is_control() || character.is_whitespace(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    /// The rules with their first lines.
    fn rules(text: &str) -> Vec<(String, RuleText)> {
        let mut pieces = Pieces::new(text.as_bytes());
        let mut buffer = Buffer::new();
        let mut found = Vec::new();
        while let Some(rule) = next_rule(&mut pieces, &mut buffer) {
            let text = String::from_utf8(buffer.text().to_vec()).unwrap();
            found.push((text, rule));
        }
        found
    }

    /// Compares texts and first lines.
    fn check(text: &str, expected: &[(&str, u32)]) {
        let found = rules(text);
        let found: Vec<(&str, u32)> = found
            .iter()
            .map(|(text, rule)| (text.as_str(), rule.line))
            .collect();
        assert_eq!(found, expected);
    }

    #[test]
    fn pieces_and_line_numbers() {
        let found: Vec<_> = Pieces::new(b"a\r\nb\rc\0d\n\ne")
            .map(|piece| (piece.bytes, piece.line, piece.end))
            .collect();
        let expected: [(&[u8], u32, End); 6] = [
            (b"a", 1, End::Both),
            (b"b", 2, End::CarriageReturn),
            (b"c", 2, End::Nul),
            (b"d", 2, End::LineFeed),
            (b"", 3, End::LineFeed),
            (b"e", 4, End::Text),
        ];
        assert_eq!(found, expected);
        assert_eq!(Pieces::new(b"").count(), 0);
    }

    #[test]
    fn continued_rules() {
        check("# x\n  a \\\n\t b\\\nc\n\nd\n", &[("a bc", 2), ("d", 6)]);
        // An empty line ends the rule.
        check("a\\\n \nb\n", &[("a", 1), ("b", 3)]);
        // A comment never goes on.
        check("# x\\\na\n", &[("a", 2)]);
        // A blank behind the backslash.
        check("a\\ \nb", &[("a\\ ", 1), ("b", 2)]);
    }

    #[test]
    fn marks() {
        let found = rules("a\\\n# x\\\nb\nc\\\n");
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].0, "ab");
        assert!(found[0].1.comment_inside && !found[0].1.unfinished);
        assert_eq!((found[1].0.as_str(), found[1].1.line), ("c", 4));
        assert!(found[1].1.unfinished && !found[1].1.comment_inside);
    }

    #[test]
    fn longest_rule() {
        let fits = "a".repeat(MAX_RULE);
        assert!(!rules(&fits)[0].1.too_long);
        let too_long = std::format!("{fits}\\\nb\nc");
        let found = rules(&too_long);
        assert!(found[0].1.too_long);
        assert_eq!((found[1].0.as_str(), found[1].1.line), ("c", 3));
    }

    #[test]
    fn misleading_text() {
        for text in ["\u{FEFF}a", "a\u{A0}b", "\u{202E}", "a\u{200B}", "\x1b"] {
            assert!(is_misleading(text.as_bytes()), "{text:?}");
        }
        assert!(is_misleading(b"\xFF"));
        assert!(!is_misleading("a\t b \u{E4}".as_bytes()));
    }
}
