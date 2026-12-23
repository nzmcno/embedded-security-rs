//! Reads one command of a shell line.
//!
//! The text is a part of a buffer. The words, without quotes and backslashes, are
//! written behind it into the same buffer. Nothing in this module implements `Debug`.

/// Most words of a command that are looked at.
pub(crate) const MAX_WORDS: usize = 48;
/// Most redirections of a command that are looked at.
const MAX_REDIRECTS: usize = 6;
/// Most substitutions of a command that are looked at.
const MAX_INNER: usize = 6;

/// What a word is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Argument,
    /// Behind `>` or `>>`.
    Output,
    /// Behind `2>`.
    Errors,
    /// Behind `>&`.
    Both,
    /// Behind `<`.
    Input,
    /// Behind `<<` or `<<<`.
    Inline,
}

/// A word, as a range of the buffer.
#[derive(Clone, Copy)]
pub(crate) struct Word {
    start: usize,
    end: usize,
    pub(crate) role: Role,
    /// Has a variable or a substitution outside single quotes.
    pub(crate) expands: bool,
    /// Has a wildcard outside quotes.
    pub(crate) wildcard: bool,
    /// Begins with a wildcard outside quotes.
    pub(crate) leads: bool,
}

impl Word {
    const EMPTY: Self = Self {
        start: 0,
        end: 0,
        role: Role::Argument,
        expands: false,
        wildcard: false,
        leads: false,
    };

    /// The bytes of the word.
    pub(crate) fn of(self, buffer: &[u8]) -> &[u8] {
        buffer.get(self.start..self.end).unwrap_or_default()
    }

    /// The last `len` bytes of the word as a word.
    pub(crate) fn tail(self, len: usize) -> Self {
        Self {
            start: self.end.saturating_sub(len).max(self.start),
            ..self
        }
    }

    pub(crate) const fn range(self) -> (usize, usize) {
        (self.start, self.end)
    }
}

/// What ends a command.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// End of the text, `;` or a line end.
    Plain,
    And,
    Or,
    Pipe,
    Background,
    Open,
    Close,
}

/// One command.
pub(crate) struct Command {
    words: [Word; MAX_WORDS],
    len: usize,
    redirects: [Word; MAX_REDIRECTS],
    redirects_len: usize,
    /// Texts in `$( )`, backquotes and `<( )`.
    inner: [(usize, usize); MAX_INNER],
    inner_len: usize,
    /// Where to go on in the text.
    pub(crate) next: usize,
    pub(crate) end: End,
    /// Something was not read: too much of it, or a form that is not followed.
    pub(crate) incomplete: bool,
    /// Has `2>&1`.
    pub(crate) errors_follow: bool,
}

impl Command {
    pub(crate) fn word(&self, index: usize) -> Option<Word> {
        if index < self.len {
            self.words.get(index).copied()
        } else {
            None
        }
    }

    /// The words from this index on.
    pub(crate) fn words_from(&self, index: usize) -> impl Iterator<Item = Word> + '_ {
        self.words.iter().take(self.len).skip(index).copied()
    }

    pub(crate) fn redirects(&self) -> impl Iterator<Item = Word> + '_ {
        self.redirects.iter().take(self.redirects_len).copied()
    }

    pub(crate) fn inner(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.inner.iter().take(self.inner_len).copied()
    }
}

struct Reader<'b> {
    /// The buffer up to `base`, with the text.
    text: &'b [u8],
    /// End of the text to read.
    end: usize,
    /// The rest of the buffer, for the words.
    free: &'b mut [u8],
    base: usize,
    written: usize,
    current: Option<Word>,
    /// What the next word is for.
    role: Role,
    command: Command,
}

/// Reads the command that begins at `at`. The text ends at `end`, the words go to
/// `base` and behind, which must not be less than `end`.
///
/// If `at` is less than `end`, `next` is larger than `at`.
pub(crate) fn read(buffer: &mut [u8], at: usize, end: usize, base: usize) -> Command {
    let mut command = Command {
        words: [Word::EMPTY; MAX_WORDS],
        len: 0,
        redirects: [Word::EMPTY; MAX_REDIRECTS],
        redirects_len: 0,
        inner: [(0, 0); MAX_INNER],
        inner_len: 0,
        next: end,
        end: End::Plain,
        incomplete: false,
        errors_follow: false,
    };
    let Some((text, free)) = buffer.split_at_mut_checked(base) else {
        command.incomplete = true;
        return command;
    };
    let mut reader = Reader {
        text,
        end,
        free,
        base,
        written: 0,
        current: None,
        role: Role::Argument,
        command,
    };
    reader.run(at);
    reader.command
}

const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r')
}

impl Reader<'_> {
    fn peek(&self, at: usize) -> Option<u8> {
        if at < self.end {
            self.text.get(at).copied()
        } else {
            None
        }
    }

    fn run(&mut self, start: usize) {
        let mut at = start;
        let mut quote: Option<u8> = None;
        while let Some(byte) = self.peek(at) {
            let next = self.peek(at + 1);
            at += 1;
            if let Some(mark) = quote {
                if byte == mark {
                    quote = None;
                } else if mark == b'"' && byte == b'\\' {
                    match next {
                        Some(escaped @ (b'"' | b'\\' | b'$' | b'`')) => {
                            self.push(escaped);
                            at += 1;
                        }
                        Some(b'\n') => at += 1,
                        _ => self.push(byte),
                    }
                } else if mark == b'"' && matches!(byte, b'$' | b'`') {
                    at = self.expansion(byte, at);
                } else {
                    self.push(byte);
                }
                continue;
            }
            match byte {
                b'\'' | b'"' => {
                    // `$'...'` has rules of its own.
                    let before = at.checked_sub(2).filter(|before| *before >= start);
                    if byte == b'\'' && before.and_then(|at| self.peek(at)) == Some(b'$') {
                        self.command.incomplete = true;
                    }
                    self.word();
                    quote = Some(byte);
                }
                b'\\' => {
                    if let Some(escaped) = next {
                        at += 1;
                        if escaped != b'\n' {
                            self.push(escaped);
                        }
                    }
                }
                _ if is_blank(byte) => self.finish(),
                b'#' if self.current.is_none() => {
                    while self.peek(at).is_some_and(|byte| byte != b'\n') {
                        at += 1;
                    }
                }
                b';' | b'\n' | b'&' | b'|' | b'(' | b')' => {
                    let (end, length) = match (byte, next) {
                        (b'&', Some(b'&')) => (End::And, 1),
                        (b'&', _) => (End::Background, 0),
                        (b'|', Some(b'|')) => (End::Or, 1),
                        (b'|', Some(b'&')) => (End::Pipe, 1),
                        (b'|', _) => (End::Pipe, 0),
                        (b'(', _) => (End::Open, 0),
                        (b')', _) => (End::Close, 0),
                        _ => (End::Plain, 0),
                    };
                    self.finish();
                    self.command.end = end;
                    self.command.next = at + length;
                    return;
                }
                b'<' | b'>' => at = self.redirect(byte, at),
                b'$' | b'`' => at = self.expansion(byte, at),
                b'*' | b'?' | b'[' => {
                    let is_first = self.current.is_none();
                    let word = self.word();
                    word.wildcard = true;
                    word.leads |= is_first;
                    self.push(byte);
                }
                _ => self.push(byte),
            }
        }
        self.finish();
        self.command.incomplete |= quote.is_some();
        self.command.next = self.end;
    }

    /// The word that is being read. Begins one if there is none.
    fn word(&mut self) -> &mut Word {
        let start = self.base + self.written;
        self.current.get_or_insert(Word {
            start,
            end: start,
            role: self.role,
            ..Word::EMPTY
        })
    }

    fn push(&mut self, byte: u8) {
        match self.free.get_mut(self.written) {
            Some(slot) => {
                *slot = byte;
                self.word().end += 1;
                self.written += 1;
            }
            None => self.command.incomplete = true,
        }
    }

    fn finish(&mut self) {
        let Some(word) = self.current.take() else {
            return;
        };
        self.role = Role::Argument;
        let command = &mut self.command;
        let (slot, len) = if word.role == Role::Argument {
            (command.words.get_mut(command.len), &mut command.len)
        } else {
            (
                command.redirects.get_mut(command.redirects_len),
                &mut command.redirects_len,
            )
        };
        match slot {
            Some(slot) => {
                *slot = word;
                *len += 1;
            }
            None => command.incomplete = true,
        }
    }

    /// Reads what follows `$` or a backquote. `at` is behind it.
    fn expansion(&mut self, byte: u8, at: usize) -> usize {
        self.word().expands = true;
        if byte == b'`' {
            return self.inner(at, true);
        }
        if self.peek(at) == Some(b'(') {
            return self.inner(at + 1, false);
        }
        self.push(byte);
        at
    }

    /// Notes the text of a substitution, which begins at `start`. Returns the place
    /// behind it. The word gets `$()` for it.
    fn inner(&mut self, start: usize, is_backquote: bool) -> usize {
        let found = if is_backquote {
            self.backquote(start)
        } else {
            self.parenthesis(start)
        };
        let end = found.unwrap_or(self.end);
        self.command.incomplete |= found.is_none();
        for byte in *b"$()" {
            self.push(byte);
        }
        // `$((1 + 2))`, but not `$((a); (b))`.
        let is_sum = !is_backquote
            && self.peek(start) == Some(b'(')
            && self.parenthesis(start + 1) == end.checked_sub(1);
        if is_sum {
            self.sum(start + 1, end);
        } else {
            self.note(start, end);
        }
        if is_backquote {
            // Backslashes in backquotes have rules of their own.
            let text = self.text.get(start..end).unwrap_or_default();
            self.command.incomplete |= text
                .windows(2)
                .any(|pair| matches!(pair, [b'\\', b'`' | b'$' | b'\\']));
        }
        (end + 1).min(self.end)
    }

    /// Notes a text with commands.
    fn note(&mut self, start: usize, end: usize) {
        match self.command.inner.get_mut(self.command.inner_len) {
            Some(slot) => {
                *slot = (start, end);
                self.command.inner_len += 1;
            }
            None => self.command.incomplete = true,
        }
    }

    /// Notes the substitutions in a calculation, which itself runs nothing.
    fn sum(&mut self, start: usize, end: usize) {
        let mut at = start;
        while at < end {
            let (from, to) = match (self.peek(at), self.peek(at + 1)) {
                (Some(b'$'), Some(b'(')) => (at + 2, self.parenthesis(at + 2)),
                (Some(b'`'), _) => (at + 1, self.backquote(at + 1)),
                _ => {
                    at += 1;
                    continue;
                }
            };
            let Some(to) = to else {
                self.command.incomplete = true;
                return;
            };
            self.note(from, to);
            at = to + 1;
        }
    }

    fn backquote(&self, start: usize) -> Option<usize> {
        let mut at = start;
        loop {
            match self.peek(at)? {
                b'`' => return Some(at),
                b'\\' => at += 2,
                _ => at += 1,
            }
        }
    }

    /// Finds the parenthesis that closes the one before `start`.
    fn parenthesis(&self, start: usize) -> Option<usize> {
        let mut at = start;
        let mut open = 1u32;
        let mut quote: Option<u8> = None;
        loop {
            let byte = self.peek(at)?;
            match quote {
                Some(mark) if byte == mark => quote = None,
                Some(b'"') if byte == b'\\' => at += 1,
                Some(_) => {}
                None => match byte {
                    b'\\' => at += 1,
                    b'\'' | b'"' => quote = Some(byte),
                    b'(' => open += 1,
                    b')' if open == 1 => return Some(at),
                    b')' => open -= 1,
                    _ => {}
                },
            }
            at += 1;
        }
    }

    /// Reads a redirection. `at` is behind its first character.
    fn redirect(&mut self, byte: u8, start: usize) -> usize {
        let mut at = start;
        // The number in `2>` is no word.
        let mut number = None;
        if let Some(word) = self.current {
            let begin = word.start.saturating_sub(self.base);
            let text = self.free.get(begin..self.written).unwrap_or_default();
            if let ([digit], Role::Argument) = (text, word.role) {
                if digit.is_ascii_digit() {
                    number = Some(*digit);
                }
            }
        }
        if number.is_some() {
            self.current = None;
        } else {
            self.finish();
        }
        if self.peek(at) == Some(b'(') {
            // `<(command)` is a word.
            self.role = Role::Argument;
            self.word().expands = true;
            return self.inner(at + 1, false);
        }
        let mut role = match (byte, number) {
            (b'<', _) => Role::Input,
            (_, Some(b'2')) => Role::Errors,
            _ => Role::Output,
        };
        match self.peek(at) {
            Some(b'<') if byte == b'<' => {
                at += 1;
                if matches!(self.peek(at), Some(b'<' | b'-')) {
                    at += 1;
                }
                role = Role::Inline;
            }
            Some(b'>' | b'|') => at += 1,
            Some(b'&') => {
                at += 1;
                let target = self.peek(at);
                if target.is_some_and(|byte| byte.is_ascii_digit() || byte == b'-') {
                    self.command.errors_follow |= number == Some(b'2') && target == Some(b'1');
                    while self
                        .peek(at)
                        .is_some_and(|byte| byte.is_ascii_digit() || byte == b'-')
                    {
                        at += 1;
                    }
                    self.role = Role::Argument;
                    return at;
                }
                if byte == b'>' {
                    role = Role::Both;
                }
            }
            _ => {}
        }
        self.role = role;
        at
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    /// All commands of a text: words, redirections with a sign in front, inner texts
    /// in braces, and `?` if something was not read.
    fn commands(text: &str) -> Vec<Vec<String>> {
        let mut buffer = text.as_bytes().to_vec();
        buffer.resize(text.len() * 4 + 8, 0);
        let mut all = Vec::new();
        let mut at = 0;
        while at < text.len() {
            let command = read(&mut buffer, at, text.len(), text.len());
            assert!(command.next > at && command.next <= text.len());
            at = command.next;
            let show = |word: Word| String::from_utf8(word.of(&buffer).to_vec()).unwrap();
            let mut list: Vec<String> = command.words_from(0).map(show).collect();
            for word in command.redirects() {
                let sign = match word.role {
                    Role::Argument => "",
                    Role::Output => ">",
                    Role::Errors => "2>",
                    Role::Both => ">&",
                    Role::Input => "<",
                    Role::Inline => "<<",
                };
                list.push(String::from(sign) + &show(word));
            }
            for (start, end) in command.inner() {
                list.push(["{", &text[start..end], "}"].concat());
            }
            if command.incomplete {
                list.push(String::from("?"));
            }
            all.push(list);
        }
        all
    }

    #[test]
    fn words_and_quotes() {
        assert_eq!(commands("  a  b\t"), [["a", "b"]]);
        assert_eq!(commands(r#"'/bin/'"sh" \-i ''"#), [["/bin/sh", "-i", ""]]);
        assert_eq!(commands(r#""a \" \x" 'c \' d"#), [["a \" \\x", "c \\", "d"]]);
        assert_eq!(commands("s\\\nh"), [["sh"]]);
        assert_eq!(commands("a 'b"), [["a", "b", "?"]]);
        assert_eq!(commands("a $'b'"), [["a", "$b", "?"]]);
        assert_eq!(commands("a # b; c"), [["a"]]);
        assert_eq!(commands("a#b"), [["a#b"]]);
    }

    #[test]
    fn separators() {
        let expected = [vec!["a"], vec!["b"], vec!["c"], vec!["d"], vec!["e"], vec!["f"]];
        assert_eq!(commands("a;b&&c||d|e&f"), expected);
        assert_eq!(commands("(a)"), [Vec::<&str>::new(), vec!["a"]]);
        let mut buffer = *b"a&&b||c|d&e;f(g)h        ";
        let mut at = 0;
        for end in [
            End::And,
            End::Or,
            End::Pipe,
            End::Background,
            End::Plain,
            End::Open,
            End::Close,
            End::Plain,
        ] {
            let command = read(&mut buffer, at, 17, 17);
            assert!(command.end == end && !command.incomplete);
            at = command.next;
        }
        assert_eq!(at, 17);
    }

    #[test]
    fn redirections() {
        assert_eq!(commands("a >b 2>c <d"), [["a", ">b", "2>c", "<d"]]);
        assert_eq!(commands("a>>b c"), [["a", "c", ">b"]]);
        assert_eq!(commands("a >b 2>&1 c"), [["a", "c", ">b"]]);
        assert_eq!(commands("a 2>&- >&b"), [["a", ">&b"]]);
        assert_eq!(commands("a 22>b"), [["a", "22", ">b"]]);
        assert_eq!(commands("a <<<b"), [["a", "<<b"]]);
        let mut buffer = *b"a >b 2>&1       ";
        assert!(read(&mut buffer, 0, 9, 9).errors_follow);
        assert!(!read(&mut buffer, 0, 8, 9).errors_follow);
    }

    #[test]
    fn substitutions() {
        assert_eq!(commands("a $(b; c) d"), [["a", "$()", "d", "{b; c}"]]);
        assert_eq!(commands("a \"x$(b \"c)\" $(d))\""), [["a", "x$()", "{b \"c)\" $(d)}"]]);
        assert_eq!(commands("a `b|c`d"), [["a", "$()d", "{b|c}"]]);
        assert_eq!(commands("a <(b) >(c)"), [["a", "$()", "$()", "{b}", "{c}"]]);
        assert_eq!(commands("a $((1 + (2)))"), [["a", "$()"]]);
        assert_eq!(commands("a $((1 + $(b) + `c`))"), [["a", "$()", "{b}", "{c}"]]);
        assert_eq!(commands("a $((b); (c))"), [["a", "$()", "{(b); (c)}"]]);
        assert_eq!(commands("a `b \\`c\\``"), [["a", "$()", "{b \\`c\\`}", "?"]]);
        assert_eq!(commands("a '$(b)' \\$x"), [["a", "$(b)", "$x"]]);
        assert_eq!(commands("a $(b"), [["a", "$()", "{b}", "?"]]);
    }

    #[test]
    fn marks() {
        let text = b"$a '$a' \"$a\" *b b* '*' x$(c)";
        let mut buffer = text.to_vec();
        buffer.resize(100, 0);
        let command = read(&mut buffer, 0, text.len(), text.len());
        let marks: Vec<_> = command
            .words_from(0)
            .map(|word| (word.expands, word.wildcard, word.leads))
            .collect();
        assert_eq!(
            marks,
            [
                (true, false, false),
                (false, false, false),
                (true, false, false),
                (false, true, true),
                (false, true, false),
                (false, false, false),
                (true, false, false),
            ]
        );
        let word = command.word(6).unwrap();
        assert_eq!(word.tail(2).of(&buffer), b"()");
        assert_eq!(word.tail(20).of(&buffer), b"x$()");
        assert!(command.word(7).is_none());
    }

    #[test]
    fn limits() {
        let words = "a ".repeat(MAX_WORDS);
        assert_eq!(commands(&words)[0].len(), MAX_WORDS);
        assert_eq!(commands(&(words + "a"))[0].last().unwrap(), "?");
        let mut buffer = *b"abc";
        assert!(read(&mut buffer, 0, 3, 3).incomplete);
        assert!(read(&mut buffer, 0, 3, 4).incomplete);
        let mut inner = "$(a) ".repeat(MAX_INNER);
        assert!(!commands(&inner)[0].contains(&String::from("?")));
        inner += "$(a)";
        assert!(commands(&inner)[0].contains(&String::from("?")));
    }
}
