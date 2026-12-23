//! Lines, commands and words.
//!
//! Words are resolved in place: without quotes and backslashes a word is never
//! longer than in the text, so no second buffer is needed. Nothing in this module
//! implements `Debug`.

/// Most words of a command that are looked at.
pub(crate) const MAX_WORDS: usize = 48;

pub(crate) const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

/// Removes blanks at the start.
pub(crate) fn trim_start(mut text: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = text {
        if !is_blank(*first) {
            break;
        }
        text = rest;
    }
    text
}

/// A range of bytes in a text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span {
    pub(crate) start: usize,
    pub(crate) end: usize,
}

impl Span {
    /// The bytes of the range, or nothing if the text is shorter.
    pub(crate) fn of(self, text: &[u8]) -> &[u8] {
        text.get(self.start..self.end).unwrap_or_default()
    }
}

/// A line without its line end.
pub(crate) struct Line {
    /// Counted from 1.
    pub(crate) number: u32,
    pub(crate) span: Span,
    pub(crate) carriage_return: bool,
}

/// Divides a file into lines. A newline at the very end does not start another
/// line.
pub(crate) fn lines(bytes: &[u8]) -> impl Iterator<Item = Line> + '_ {
    let mut start = 0usize;
    let mut number = 0u32;
    bytes
        .strip_suffix(b"\n")
        .unwrap_or(bytes)
        .split(|&byte| byte == b'\n')
        .map(move |line| {
            let text = line.strip_suffix(b"\r").unwrap_or(line);
            let span = Span {
                start,
                end: start.saturating_add(text.len()),
            };
            start = start.saturating_add(line.len()).saturating_add(1);
            number = number.saturating_add(1);
            Line {
                number,
                span,
                carriage_return: text.len() != line.len(),
            }
        })
}

/// How words are divided.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Grammar {
    /// Like a shell: quotes, backslashes, redirections.
    Shell,
    /// Like `inetd.conf`: blanks and quotes only.
    Plain,
}

/// The words of a command, as ranges of its text.
pub(crate) struct Words {
    spans: [Span; MAX_WORDS],
    len: usize,
    /// A quote is not closed, or there are more words than fit.
    pub(crate) incomplete: bool,
}

impl Words {
    const fn new() -> Self {
        Self {
            spans: [Span { start: 0, end: 0 }; MAX_WORDS],
            len: 0,
            incomplete: false,
        }
    }

    fn push(&mut self, span: Span) {
        match self.spans.get_mut(self.len) {
            Some(slot) => {
                *slot = span;
                self.len += 1;
            }
            None => self.incomplete = true,
        }
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn get(&self, index: usize) -> Option<Span> {
        if index < self.len {
            self.spans.get(index).copied()
        } else {
            None
        }
    }

    /// Replaces an existing word.
    pub(crate) fn set(&mut self, index: usize, span: Span) {
        if index < self.len {
            if let Some(slot) = self.spans.get_mut(index) {
                *slot = span;
            }
        }
    }
}

/// One command of a text with several.
pub(crate) struct Piece {
    /// Where the command ends.
    pub(crate) end: usize,
    /// Where to go on. Larger than the start, unless the text is at its end.
    pub(crate) next: usize,
    /// There is a substitution inside double quotes, whose command is not seen, or
    /// a `$'...'`, whose end is not certain.
    pub(crate) hidden: bool,
}

/// Finds the end of the command that begins at `start`. Commands end at `;`, `&`,
/// `|`, parentheses, backquotes, line ends and comments outside quotes.
///
/// `a &>b c` is one command in bash and two in a POSIX shell. It is divided, so
/// that `c` is looked at.
pub(crate) fn next_command(text: &[u8], start: usize) -> Piece {
    let mut at = start;
    let mut quote: Option<u8> = None;
    let mut hidden = false;
    // Behind `$(...)` and backquotes a word can go on, so `#` starts no comment.
    let mut previous = match start.checked_sub(1).and_then(|before| text.get(before)) {
        Some(&(end @ (b')' | b'`'))) => end,
        _ => b' ',
    };
    while let Some(&byte) = text.get(at) {
        let next = text.get(at.saturating_add(1)).copied();
        match quote {
            Some(mark) if byte == mark => quote = None,
            Some(b'"') => {
                if byte == b'\\' {
                    at += 1;
                } else if byte == b'`' || (byte == b'$' && next == Some(b'(')) {
                    hidden = true;
                }
            }
            Some(_) => {}
            None => match byte {
                b'\\' => at += 1,
                b'\'' | b'"' => {
                    hidden |= byte == b'\'' && previous == b'$';
                    quote = Some(byte);
                }
                b'#' if is_blank(previous) => {
                    let rest = text.get(at..).unwrap_or_default();
                    let length = rest
                        .iter()
                        .position(|&byte| byte == b'\n')
                        .unwrap_or(rest.len());
                    return Piece {
                        end: at,
                        next: at.saturating_add(length),
                        hidden,
                    };
                }
                // Parts of the redirections `>&`, `<&` and `>|`.
                b'&' if matches!(previous, b'<' | b'>') => {}
                b'|' if previous == b'>' => {}
                b';' | b'&' | b'|' | b'(' | b')' | b'`' | b'\n' => {
                    return Piece {
                        end: at,
                        next: at.saturating_add(1),
                        hidden,
                    };
                }
                _ => {}
            },
        }
        previous = byte;
        at += 1;
    }
    Piece {
        end: text.len(),
        next: text.len(),
        hidden,
    }
}

/// Divides a command into words. Quotes and backslashes are resolved in `text`,
/// redirections are left out.
pub(crate) fn split_words(text: &mut [u8], grammar: Grammar) -> Words {
    let shell = grammar == Grammar::Shell;
    let mut words = Words::new();
    let mut quote: Option<u8> = None;
    let mut read = 0usize;
    // Never overtakes `read`.
    let mut write = 0usize;
    let mut word_start: Option<usize> = None;
    // The next word is the target of a redirection.
    let mut skip = false;

    while let Some(&byte) = text.get(read) {
        read += 1;
        let next = text.get(read).copied();
        let literal = match quote {
            Some(mark) if byte == mark => {
                quote = None;
                continue;
            }
            Some(b'"') if shell && byte == b'\\' => match next {
                Some(b'\n') => {
                    read += 1;
                    continue;
                }
                Some(escaped @ (b'"' | b'\\' | b'$' | b'`')) => {
                    read += 1;
                    escaped
                }
                _ => byte,
            },
            Some(_) => byte,
            None => match byte {
                b'\'' | b'"' => {
                    quote = Some(byte);
                    word_start = word_start.or(Some(write));
                    continue;
                }
                b'\\' if shell => {
                    read += 1;
                    match next {
                        None | Some(b'\n') => continue,
                        Some(escaped) => escaped,
                    }
                }
                b'<' | b'>' if shell => {
                    if let Some(start) = word_start.take() {
                        let span = Span { start, end: write };
                        // `2>` and `&>`
                        if span.of(text).iter().any(|b| !b.is_ascii_digit() && *b != b'&') {
                            finish(&mut words, span, &mut skip);
                        }
                    }
                    while matches!(text.get(read), Some(b'<' | b'>' | b'&' | b'|')) {
                        read += 1;
                    }
                    skip = true;
                    continue;
                }
                _ if is_blank(byte) => {
                    if let Some(start) = word_start.take() {
                        finish(&mut words, Span { start, end: write }, &mut skip);
                    }
                    continue;
                }
                _ => byte,
            },
        };
        word_start = word_start.or(Some(write));
        if let Some(slot) = text.get_mut(write) {
            *slot = literal;
        }
        write += 1;
    }
    if let Some(start) = word_start {
        finish(&mut words, Span { start, end: write }, &mut skip);
    }
    if quote.is_some() {
        words.incomplete = true;
    }
    words
}

fn finish(words: &mut Words, span: Span, skip: &mut bool) {
    if *skip {
        *skip = false;
    } else {
        words.push(span);
    }
}

/// An argument of a program, read as `getopt` does.
pub(crate) enum Arg {
    /// `-x`, and its value if the option takes one.
    Short(u8, Option<Span>),
    /// `--name` or `--name=value`, without the dashes.
    Long(Span, Option<Span>),
    /// `--`, with its index.
    End(usize),
    /// Another word, with its index.
    Operand(usize),
}

/// Reads the arguments of a program.
pub(crate) struct Options<'w> {
    words: &'w Words,
    at: usize,
    /// Rest of a word with several short options.
    cluster: Option<Span>,
    /// Short options that take a value.
    with_value: &'static [u8],
    ended: bool,
}

impl<'w> Options<'w> {
    pub(crate) const fn new(words: &'w Words, first: usize, with_value: &'static [u8]) -> Self {
        Self {
            words,
            at: first,
            cluster: None,
            with_value,
            ended: false,
        }
    }

    pub(crate) fn read(&mut self, text: &[u8]) -> Option<Arg> {
        if let Some(cluster) = self.cluster.take() {
            return Some(self.short(text, cluster));
        }
        let index = self.at;
        let span = self.take_word()?;
        if self.ended {
            return Some(Arg::Operand(index));
        }
        Some(match span.of(text) {
            [b'-', b'-'] => {
                self.ended = true;
                Arg::End(index)
            }
            [b'-', b'-', name @ ..] => {
                let start = span.start.saturating_add(2);
                match name.iter().position(|&byte| byte == b'=') {
                    Some(length) => {
                        let end = start.saturating_add(length);
                        let value = Span {
                            start: end.saturating_add(1),
                            end: span.end,
                        };
                        Arg::Long(Span { start, end }, Some(value))
                    }
                    None => Arg::Long(
                        Span {
                            start,
                            end: span.end,
                        },
                        None,
                    ),
                }
            }
            [b'-', _, ..] => {
                let cluster = Span {
                    start: span.start.saturating_add(1),
                    end: span.end,
                };
                self.short(text, cluster)
            }
            _ => Arg::Operand(index),
        })
    }

    /// Takes the next word as the value of a long option.
    pub(crate) fn take_word(&mut self) -> Option<Span> {
        let span = self.words.get(self.at)?;
        self.at += 1;
        Some(span)
    }

    fn short(&mut self, text: &[u8], cluster: Span) -> Arg {
        let letter = text.get(cluster.start).copied().unwrap_or(b'-');
        let rest = Span {
            start: cluster.start.saturating_add(1),
            end: cluster.end,
        };
        let rest = (rest.start < rest.end).then_some(rest);
        if self.with_value.contains(&letter) {
            let value = rest.or_else(|| self.take_word());
            return Arg::Short(letter, value);
        }
        self.cluster = rest;
        Arg::Short(letter, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    fn words(text: &str, grammar: Grammar) -> (Vec<String>, bool) {
        let mut bytes = text.as_bytes().to_vec();
        let words = split_words(&mut bytes, grammar);
        let list = (0..words.len())
            .filter_map(|index| words.get(index))
            .map(|span| String::from_utf8_lossy(span.of(&bytes)).into_owned())
            .collect();
        (list, words.incomplete)
    }

    fn shell(text: &str) -> Vec<String> {
        words(text, Grammar::Shell).0
    }

    #[test]
    fn line_numbers_and_ends() {
        let text = b"one\r\n\nthree";
        let all: Vec<_> = lines(text)
            .map(|line| (line.number, line.span.of(text).to_vec(), line.carriage_return))
            .collect();
        assert_eq!(
            all,
            [
                (1, b"one".to_vec(), true),
                (2, Vec::new(), false),
                (3, b"three".to_vec(), false),
            ]
        );
        assert_eq!(lines(b"").count(), 1);
        assert_eq!(lines(b"\n").count(), 1);
        assert_eq!(lines(b"a\n").count(), 1);
        assert_eq!(lines(b"a\n\n").count(), 2);
    }

    #[test]
    fn quotes_and_backslashes() {
        assert_eq!(shell("  a  b\t"), ["a", "b"]);
        assert_eq!(shell(r#"'/bin/'"sh" \-i"#), ["/bin/sh", "-i"]);
        assert_eq!(shell(r#""a \" b" 'c \' d"#), ["a \" b", "c \\", "d"]);
        assert_eq!(shell(r#""a\b" '' x"#), ["a\\b", "", "x"]);
        assert_eq!(shell("s\\\nh"), ["sh"]);
        assert_eq!(shell("sh \\"), ["sh"]);
        let plain = words(r"a\b 'c d' e>f", Grammar::Plain);
        assert_eq!(plain.0, ["a\\b", "c d", "e>f"]);
        assert!(!plain.1);
        assert!(words("a 'b", Grammar::Shell).1);
    }

    #[test]
    fn redirections_are_left_out() {
        assert_eq!(shell("sh <in >out 2>&1 -i"), ["sh", "-i"]);
        assert_eq!(shell("sh</dev/x> /dev/y"), ["sh"]);
        assert_eq!(shell("sh &>out a 2>>log b"), ["sh", "a", "b"]);
        assert_eq!(shell("sh 2> out"), ["sh"]);
        assert_eq!(shell("exec >&- x"), ["exec", "x"]);
    }

    #[test]
    fn too_many_words() {
        let fits = "a ".repeat(MAX_WORDS);
        let (list, incomplete) = words(&fits, Grammar::Shell);
        assert_eq!((list.len(), incomplete), (MAX_WORDS, false));
        let (list, incomplete) = words(&(fits + "a"), Grammar::Shell);
        assert_eq!((list.len(), incomplete), (MAX_WORDS, true));
    }

    fn commands(text: &str) -> Vec<&str> {
        let mut all = Vec::new();
        let mut start = 0;
        while start < text.len() {
            let piece = next_command(text.as_bytes(), start);
            all.push(&text[start..piece.end]);
            assert!(piece.next > start);
            start = piece.next;
        }
        all
    }

    #[test]
    fn commands_are_divided() {
        assert_eq!(commands("a;b&&c|d"), ["a", "b", "", "c", "d"]);
        assert_eq!(commands("a ';' \"&\" \\; b"), ["a ';' \"&\" \\; b"]);
        assert_eq!(commands("a >&2 <&3 >|c"), ["a >&2 <&3 >|c"]);
        assert_eq!(commands("a &>b c"), ["a ", ">b c"]);
        assert_eq!(commands("a # b; c"), ["a "]);
        assert_eq!(commands("a#b"), ["a#b"]);
        assert_eq!(commands("a;#b;c"), ["a", ""]);
        assert_eq!(commands("$(a)#;b"), ["$", "a", "#", "b"]);
        assert_eq!(commands("`a`#;b"), ["", "a", "#", "b"]);
        assert_eq!(commands("(a)"), ["", "a"]);
        assert_eq!(commands("a\\"), ["a\\"]);
    }

    #[test]
    fn substitutions_in_double_quotes() {
        assert!(next_command(b"a \"$(b)\"", 0).hidden);
        assert!(next_command(b"a \"`b`\"", 0).hidden);
        assert!(!next_command(b"a '$(b)'", 0).hidden);
        assert!(!next_command(b"a \"$b\"", 0).hidden);
        assert!(next_command(br"a $'\'' ; b", 0).hidden);
        assert!(!next_command(br"a \$'b' '$'", 0).hidden);
    }

    #[test]
    fn options_like_getopt() {
        let mut text = b"-nl /x -l/y --a=b --c d -- -e".to_vec();
        let words = split_words(&mut text, Grammar::Shell);
        let mut options = Options::new(&words, 0, b"l");
        let mut seen = Vec::new();
        while let Some(arg) = options.read(&text) {
            let show = |span: Span| String::from_utf8_lossy(span.of(&text)).into_owned();
            seen.push(match arg {
                Arg::Short(letter, value) => {
                    (String::from(char::from(letter)), value.map(show))
                }
                Arg::Long(name, value) => (show(name), value.map(show)),
                Arg::End(_) => (String::from("end"), None),
                Arg::Operand(index) => (String::from("operand"), words.get(index).map(show)),
            });
        }
        let expected = [
            ("n", None),
            ("l", Some("/x")),
            ("l", Some("/y")),
            ("a", Some("b")),
            ("c", None),
            ("operand", Some("d")),
            ("end", None),
            ("operand", Some("-e")),
        ]
        .map(|(name, value)| (String::from(name), value.map(String::from)));
        assert_eq!(seen, expected);
    }
}
