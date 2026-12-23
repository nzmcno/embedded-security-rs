//! Splits command text into commands and words.
//!
//! This is not a shell. It knows quotes, backslashes, separators, comments and references such as
//! `${name}`, and nothing else. It never evaluates anything.

/// Longest word that is kept. Longer words are marked and cannot be compared.
pub(crate) const MAX_WORD: usize = 64;

/// Longest text in `${...}`. Without a limit, a row of `${` that is never closed would be searched
/// to the end of the text again and again.
const MAX_REFERENCE: usize = 256;

/// How the text is split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Commands as stored in a variable.
    Commands,
    /// Commands inside the quotes of a `setenv`: quotes and backslashes are dropped, so that
    /// every separator counts.
    NestedCommands,
    /// Kernel arguments: double quotes protect blanks, nothing else is special.
    Arguments,
    /// Kernel arguments inside a `setenv`: quotes and backslashes are dropped.
    NestedArguments,
}

impl Mode {
    const fn drops_quotes(self) -> bool {
        matches!(self, Self::NestedCommands | Self::NestedArguments)
    }

    const fn has_separators(self) -> bool {
        matches!(self, Self::Commands | Self::NestedCommands)
    }
}

/// End of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Separator {
    /// `;` or `&`: the next command runs in any case. Parentheses are ordinary characters, as in
    /// `mtdparts=x:1M(boot)`.
    Sequence,
    /// Line end.
    Newline,
    /// `&&`, `||` or `|`: whether the next command runs depends on this one.
    Conditional,
    /// `#` at the start of a word. The rest of the line is a comment in one of the two shells.
    Comment,
}

/// A piece of the text.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Token<'a> {
    Word(Word<'a>),
    Separator(Separator),
}

/// A word with its quotes removed. References to variables are left out of the text and noted.
#[derive(Clone, Copy)]
pub(crate) struct Word<'a> {
    text: [u8; MAX_WORD],
    len: usize,
    too_long: bool,
    quoted: bool,
    references: u8,
    /// Length of the literal text before the first reference.
    first_reference: usize,
    name: Option<&'a [u8]>,
    raw: &'a [u8],
    start: usize,
    end: usize,
}

impl core::fmt::Debug for Word<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Word")
            .field("len", &self.len)
            .field("references", &self.references)
            .finish_non_exhaustive()
    }
}

impl<'a> Word<'a> {
    const fn new(start: usize) -> Self {
        Self {
            text: [0; MAX_WORD],
            len: 0,
            too_long: false,
            quoted: false,
            references: 0,
            first_reference: 0,
            name: None,
            raw: &[],
            start,
            end: start,
        }
    }

    fn push(&mut self, byte: u8) {
        match self.text.get_mut(self.len) {
            Some(slot) => {
                *slot = byte;
                self.len += 1;
            }
            None => self.too_long = true,
        }
    }

    fn refer(&mut self, name: Option<&'a [u8]>) {
        if self.references == 0 {
            self.first_reference = self.len;
            self.name = name;
        }
        self.references = self.references.saturating_add(1);
    }

    /// The literal text, without references, cut at [`MAX_WORD`].
    pub(crate) fn literal(&self) -> &[u8] {
        self.text.get(..self.len).unwrap_or(&[])
    }

    /// The text, if it is complete: no reference, not too long.
    pub(crate) fn text(&self) -> Option<&[u8]> {
        if self.references == 0 && !self.too_long {
            Some(self.literal())
        } else {
            None
        }
    }

    /// The text as a part of the input. `None` if it is not complete or had quotes in the middle.
    pub(crate) fn borrowed(&self) -> Option<&'a [u8]> {
        let inner = trim_quotes(self.raw);
        (self.text() == Some(inner)).then_some(inner)
    }

    /// Literal text before the first reference, or all of it.
    pub(crate) fn prefix(&self) -> &[u8] {
        if self.references == 0 {
            self.literal()
        } else {
            self.text.get(..self.first_reference).unwrap_or(&[])
        }
    }

    /// Name of the variable if the word is one reference and nothing else.
    pub(crate) const fn sole_reference(&self) -> Option<&'a [u8]> {
        if self.references == 1 && self.len == 0 {
            self.name
        } else {
            None
        }
    }

    /// Name of the variable if the word is literal text followed by one reference.
    pub(crate) const fn final_reference(&self) -> Option<&'a [u8]> {
        if self.references == 1 && self.first_reference == self.len && !self.too_long {
            self.name
        } else {
            None
        }
    }

    pub(crate) const fn has_reference(&self) -> bool {
        self.references > 0
    }

    pub(crate) const fn is_too_long(&self) -> bool {
        self.too_long
    }

    /// `true` if the word had quotes or backslashes. A keyword such as `if` must not.
    pub(crate) const fn is_quoted(&self) -> bool {
        self.quoted
    }

    /// The word as written, quotes included.
    pub(crate) const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    pub(crate) const fn start(&self) -> usize {
        self.start
    }

    pub(crate) const fn end(&self) -> usize {
        self.end
    }
}

/// Splits text into [`Token`]s. Every step moves forward, so it ends after at most one token per
/// byte.
#[derive(Clone)]
pub(crate) struct Lexer<'a> {
    data: &'a [u8],
    pos: usize,
    mode: Mode,
}

impl<'a> Lexer<'a> {
    pub(crate) const fn new(data: &'a [u8], mode: Mode) -> Self {
        Self { data, pos: 0, mode }
    }

    /// The next word. Ends at the first separator.
    pub(crate) fn next_word(&mut self) -> Option<Word<'a>> {
        match self.next()? {
            Token::Word(word) => Some(word),
            Token::Separator(_) => None,
        }
    }

    /// A part of the input, by the positions of words.
    pub(crate) fn slice(&self, start: usize, end: usize) -> &'a [u8] {
        self.data.get(start..end).unwrap_or(&[])
    }

    /// The input that has not been read.
    fn rest(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or(&[])
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn separator(&mut self, separator: Separator, len: usize) -> Option<Token<'a>> {
        self.pos += len;
        Some(Token::Separator(separator))
    }

    fn word(&mut self) -> Word<'a> {
        let mut word = Word::new(self.pos);
        let mut quote = None;
        while let Some(byte) = self.peek() {
            match (quote, byte) {
                (Some(open), _) if byte == open => {
                    quote = None;
                    self.pos += 1;
                }
                (Some(b'\''), _) => {
                    word.push(byte);
                    self.pos += 1;
                }
                (None, _) if self.ends_word(byte) => break,
                (None, b'\'' | b'"') if self.is_quote(byte) => {
                    word.quoted = true;
                    if !self.mode.drops_quotes() {
                        quote = Some(byte);
                    }
                    self.pos += 1;
                }
                (_, b'\\') if self.mode != Mode::Arguments => self.escape(&mut word),
                (_, b'$') => self.reference(&mut word),
                _ => {
                    word.push(byte);
                    self.pos += 1;
                }
            }
        }
        word.end = self.pos;
        word.raw = self.data.get(word.start..word.end).unwrap_or(&[]);
        word
    }

    const fn is_quote(&self, byte: u8) -> bool {
        // The kernel knows double quotes only.
        byte == b'"' || !matches!(self.mode, Mode::Arguments)
    }

    const fn is_blank(&self, byte: u8) -> bool {
        if self.mode.has_separators() {
            matches!(byte, b' ' | b'\t' | b'\r')
        } else {
            is_argument_blank(byte)
        }
    }

    const fn ends_word(&self, byte: u8) -> bool {
        self.is_blank(byte)
            || (self.mode.has_separators() && matches!(byte, b'\n' | b';' | b'&' | b'|'))
    }

    fn escape(&mut self, word: &mut Word<'a>) {
        word.quoted = true;
        self.pos += 1;
        if self.mode.drops_quotes() {
            return;
        }
        match self.peek() {
            // In a listing, a line end that belongs to the value has a backslash before it. It
            // still separates commands.
            None | Some(b'\n') => {}
            Some(next) => {
                word.push(next);
                self.pos += 1;
            }
        }
    }

    /// Read `$name`, `${name}`, `$(name)` or `$` followed by something else.
    fn reference(&mut self, word: &mut Word<'a>) {
        self.pos += 1;
        let rest = self.rest();
        let close = match rest.first() {
            Some(b'{') => Some(b'}'),
            Some(b'(') => Some(b')'),
            _ => None,
        };
        if let Some(close) = close {
            let inner = rest.get(1..).unwrap_or(&[]);
            let end = inner
                .iter()
                .take(MAX_REFERENCE)
                .position(|&byte| byte == close);
            match end {
                Some(len) => {
                    let name = inner.get(..len).unwrap_or(&[]);
                    word.refer(is_reference_name(name).then_some(name));
                    self.pos += len + 2;
                }
                None => {
                    // Not closed, or too long: the meaning is unknown, but the text is still
                    // looked at.
                    word.refer(None);
                    self.pos += 1;
                }
            }
            return;
        }
        let len = rest
            .iter()
            .take_while(|&&byte| byte.is_ascii_alphanumeric() || byte == b'_')
            .count();
        if len > 0 {
            word.refer(rest.get(..len));
            self.pos += len;
        } else if matches!(rest.first(), Some(b'?' | b'#' | b'*' | b'@' | b'$' | b'!')) {
            word.refer(None);
            self.pos += 1;
        } else {
            word.push(b'$');
        }
    }
}

impl<'a> Iterator for Lexer<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Token<'a>> {
        loop {
            let byte = self.peek()?;
            match byte {
                _ if self.is_blank(byte) => self.pos += 1,
                b'\n' if self.mode.has_separators() => return self.separator(Separator::Newline, 1),
                _ if !self.mode.has_separators() => return Some(Token::Word(self.word())),
                b';' => return self.separator(Separator::Sequence, 1),
                b'&' | b'|' => {
                    let double = self.data.get(self.pos.saturating_add(1)) == Some(&byte);
                    return if double {
                        self.separator(Separator::Conditional, 2)
                    } else if byte == b'|' {
                        self.separator(Separator::Conditional, 1)
                    } else {
                        self.separator(Separator::Sequence, 1)
                    };
                }
                b'#' => return self.separator(Separator::Comment, 1),
                _ => return Some(Token::Word(self.word())),
            }
        }
    }
}

/// Characters that separate kernel arguments: white space of ASCII, and 0xA0, the no-break space of
/// Latin-1, which the kernel counts as well.
pub(crate) const fn is_argument_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r' | 0xA0)
}

/// Remove quotes at both ends, balanced or not.
pub(crate) fn trim_quotes(mut text: &[u8]) -> &[u8] {
    while let [b'\'' | b'"', rest @ ..] = text {
        text = rest;
    }
    while let [rest @ .., b'\'' | b'"'] = text {
        text = rest;
    }
    text
}

/// `true` for a name inside braces that is a plain name, not an expression such as `x:-y`.
fn is_reference_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.iter().all(|&byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'#' | b',' | b'@')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    /// Words as text, separators as symbols, references as `$`.
    fn tokens(text: &[u8], mode: Mode) -> Vec<String> {
        Lexer::new(text, mode)
            .map(|token| match token {
                Token::Word(word) => {
                    let mut out = String::from_utf8_lossy(word.literal()).into_owned();
                    if word.has_reference() {
                        out.push('$');
                    }
                    out
                }
                Token::Separator(Separator::Sequence) => String::from(";"),
                Token::Separator(Separator::Newline) => String::from("NL"),
                Token::Separator(Separator::Conditional) => String::from("&&"),
                Token::Separator(Separator::Comment) => String::from("#"),
            })
            .collect()
    }

    fn first_word(text: &[u8]) -> Word<'_> {
        Lexer::new(text, Mode::Commands).next_word().unwrap()
    }

    #[test]
    fn separators() {
        assert_eq!(
            tokens(b"a b;c&&d||e\nf & g | h", Mode::Commands),
            ["a", "b", ";", "c", "&&", "d", "&&", "e", "NL", "f", ";", "g", "&&", "h"]
        );
        assert_eq!(tokens(b"", Mode::Commands), Vec::<String>::new());
        assert_eq!(tokens(b"  \t", Mode::Commands), Vec::<String>::new());
    }

    #[test]
    fn parentheses_belong_to_the_word() {
        for mode in [Mode::Commands, Mode::NestedCommands] {
            assert_eq!(
                tokens(b"p=1M(boot),- b;c", mode),
                ["p=1M(boot),-", "b", ";", "c"]
            );
            assert_eq!(tokens(b"(a)", mode), ["(a)"]);
        }
    }

    #[test]
    fn quotes_and_escapes_are_removed() {
        assert_eq!(tokens(b"tf\"t\"pb'o'ot", Mode::Commands), ["tftpboot"]);
        assert_eq!(tokens(b"t\\ftpboot", Mode::Commands), ["tftpboot"]);
        assert_eq!(tokens(b"'a;b c' d", Mode::Commands), ["a;b c", "d"]);
        assert_eq!(tokens(b"a\\;b", Mode::Commands), ["a;b"]);
        assert_eq!(tokens(b"a\\\nb", Mode::Commands), ["a", "NL", "b"]);
        assert_eq!(tokens(b"\"open; x", Mode::Commands), ["open; x"]);
        assert_eq!(tokens(b"a\\", Mode::Commands), ["a"]);
    }

    #[test]
    fn nested_commands_see_every_separator() {
        assert_eq!(
            tokens(b"'a b; c \"d\"; e\\;f'", Mode::NestedCommands),
            ["a", "b", ";", "c", "d", ";", "e", ";", "f"]
        );
    }

    #[test]
    fn comments_begin_only_at_a_word() {
        assert_eq!(tokens(b"a # b", Mode::Commands), ["a", "#", "b"]);
        assert_eq!(tokens(b"bootm ${x}#conf", Mode::Commands), ["bootm", "#conf$"]);
    }

    #[test]
    fn references() {
        let word = first_word(b"${addr}#conf");
        assert!(word.has_reference());
        assert_eq!(word.literal(), b"#conf");
        assert_eq!(word.prefix(), b"");
        assert_eq!(word.sole_reference(), None);
        assert_eq!(word.text(), None);

        assert_eq!(first_word(b"$name").sole_reference(), Some(&b"name"[..]));
        assert_eq!(first_word(b"\"${a.b}\"").sole_reference(), Some(&b"a.b"[..]));
        assert_eq!(first_word(b"$(old)").sole_reference(), Some(&b"old"[..]));

        let word = first_word(b"bootcmd_${target}");
        assert_eq!(word.prefix(), b"bootcmd_");
        assert_eq!(word.final_reference(), Some(&b"target"[..]));

        for unknown in [&b"${a:-b}"[..], b"${a", b"$?", b"${}"] {
            let word = first_word(unknown);
            assert!(word.has_reference());
            assert_eq!(word.sole_reference(), None);
        }
        assert_eq!(first_word(b"'$x'").text(), Some(&b"$x"[..]));
        assert_eq!(first_word(b"$").text(), Some(&b"$"[..]));
        assert_eq!(first_word(b"a$/b").text(), Some(&b"a$/b"[..]));
    }

    #[test]
    fn reference_length_limit() {
        let reference = |len: usize| {
            let mut text = b"${".to_vec();
            text.resize(len + 2, b'a');
            text.push(b'}');
            text
        };
        let exact = reference(MAX_REFERENCE - 1);
        assert!(first_word(&exact).sole_reference().is_some());
        let long = reference(MAX_REFERENCE);
        assert!(first_word(&long).has_reference());
        assert_eq!(first_word(&long).sole_reference(), None);
    }

    #[test]
    fn word_length_limit() {
        let exact = [b'a'; MAX_WORD];
        assert_eq!(first_word(&exact).text(), Some(&exact[..]));
        let long = [b'a'; MAX_WORD + 1];
        let word = first_word(&long);
        assert!(word.is_too_long());
        assert_eq!(word.text(), None);
        assert_eq!(word.literal(), &exact[..]);
        assert_eq!(word.raw().len(), MAX_WORD + 1);
    }

    #[test]
    fn borrowed_needs_text_in_one_piece() {
        assert_eq!(first_word(b"name x").borrowed(), Some(&b"name"[..]));
        assert_eq!(first_word(b"'name' x").borrowed(), Some(&b"name"[..]));
        assert_eq!(first_word(b"na\"me\" x").borrowed(), None);
        assert_eq!(first_word(b"n$x").borrowed(), None);
    }

    #[test]
    fn kernel_arguments_keep_shell_characters() {
        assert_eq!(
            tokens(b"mtdparts=x:1M(boot),- a;b #c 'd e'", Mode::Arguments),
            ["mtdparts=x:1M(boot),-", "a;b", "#c", "'d", "e'"]
        );
        assert_eq!(
            tokens(b"p=\"x y\" q", Mode::Arguments),
            ["p=x y", "q"]
        );
        assert_eq!(
            tokens(b"'rw init=/x' a\\ b", Mode::NestedArguments),
            ["rw", "init=/x", "a", "b"]
        );
    }

    #[test]
    fn kernel_arguments_end_at_every_blank_of_the_kernel() {
        for mode in [Mode::Arguments, Mode::NestedArguments] {
            assert_eq!(
                tokens(b"a\x0bb\x0c\xa0c\nd\re\t\xa0", mode),
                ["a", "b", "c", "d", "e"]
            );
        }
        assert_eq!(tokens(b"p=\"x\x0by\"", Mode::Arguments), ["p=x\x0by"]);
        // Commands know fewer blanks.
        assert_eq!(tokens(b"a\x0bb c", Mode::Commands), ["a\x0bb", "c"]);
    }
}
