//! Splits a line into words.

/// One word of a line, without its double quotes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Word<'a> {
    pub(crate) text: &'a [u8],
    pub(crate) quoted: bool,
    /// The text contains a backslash and is not what it stands for.
    escaped: bool,
}

/// The words of a line.
///
/// A word in double quotes may contain spaces, and a backslash takes the special
/// meaning from the next byte. `iptables-save` writes comments and log prefixes
/// like this. Quotes or backslashes anywhere else make the line `broken`: how
/// `iptables-restore` reads them is not documented.
pub(crate) struct Words<'a> {
    rest: &'a [u8],
    pub(crate) broken: bool,
}

pub(crate) const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r')
}

pub(crate) fn trim(mut text: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = text {
        if !is_space(*first) {
            break;
        }
        text = rest;
    }
    while let [rest @ .., last] = text {
        if !is_space(*last) {
            break;
        }
        text = rest;
    }
    text
}

impl<'a> Words<'a> {
    pub(crate) const fn new(line: &'a [u8]) -> Self {
        Self {
            rest: line,
            broken: false,
        }
    }

    /// The next word if it is an argument that can be compared.
    pub(crate) fn argument(&mut self) -> Option<&'a [u8]> {
        self.next()
            .filter(|word| !word.escaped && word.text != b"!")
            .map(|word| word.text)
    }

    fn fail(&mut self) -> Option<Word<'a>> {
        self.broken = true;
        self.rest = &[];
        None
    }

    fn quoted(&mut self, text: &'a [u8]) -> Option<Word<'a>> {
        let mut escaped = false;
        let mut skip = false;
        for (index, byte) in text.iter().enumerate() {
            if skip {
                skip = false;
            } else if *byte == b'\\' {
                skip = true;
                escaped = true;
            } else if *byte == b'"' {
                let (word, rest) = text.split_at_checked(index)?;
                let rest = rest.strip_prefix(b"\"").unwrap_or(rest);
                if rest.first().is_some_and(|next| !is_space(*next)) {
                    return self.fail();
                }
                self.rest = rest;
                return Some(Word {
                    text: word,
                    quoted: true,
                    escaped,
                });
            }
        }
        self.fail()
    }
}

impl<'a> Iterator for Words<'a> {
    type Item = Word<'a>;

    fn next(&mut self) -> Option<Word<'a>> {
        let line = trim(self.rest);
        if line.is_empty() {
            self.rest = line;
            return None;
        }
        if let Some(text) = line.strip_prefix(b"\"") {
            return self.quoted(text);
        }
        let end = line
            .iter()
            .position(|byte| is_space(*byte))
            .unwrap_or(line.len());
        let (text, rest) = line.split_at_checked(end)?;
        if text.iter().any(|byte| matches!(byte, b'"' | b'\'' | b'\\')) {
            return self.fail();
        }
        self.rest = rest;
        Some(Word {
            text,
            quoted: false,
            escaped: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn split(line: &str) -> (Vec<&str>, bool) {
        let mut words = Words::new(line.as_bytes());
        let mut found = Vec::new();
        for word in words.by_ref() {
            found.push(core::str::from_utf8(word.text).unwrap());
        }
        (found, words.broken)
    }

    #[test]
    fn plain_and_quoted_words() {
        assert_eq!(split("  -A\tINPUT -j  DROP\r"), (["-A", "INPUT", "-j", "DROP"].to_vec(), false));
        assert_eq!(
            split(r#"--comment "a -j ACCEPT" -j DROP"#),
            (["--comment", "a -j ACCEPT", "-j", "DROP"].to_vec(), false)
        );
        assert_eq!(split(r#""a \" b" c"#), ([r#"a \" b"#, "c"].to_vec(), false));
        assert_eq!(split(r#""" x"#), (["", "x"].to_vec(), false));
        assert_eq!(split(""), (Vec::new(), false));
    }

    #[test]
    fn broken_lines_stop() {
        for line in [
            r#"a "b"#,
            r#"a "b\""#,
            r#"a "b"c d"#,
            r#"a b"c d"#,
            "a 'b c'",
            r"a b\ c",
        ] {
            assert_eq!(split(line), (["a"].to_vec(), true), "{line}");
        }
    }

    #[test]
    fn arguments() {
        let mut words = Words::new(br#"a "b" "c\"" ! d"#);
        assert_eq!(words.argument(), Some(&b"a"[..]));
        assert_eq!(words.argument(), Some(&b"b"[..]));
        assert_eq!(words.argument(), None);
        assert_eq!(words.argument(), None);
        assert_eq!(words.argument(), Some(&b"d"[..]));
        assert_eq!(words.argument(), None);
        assert!(!words.broken);
    }

    #[test]
    fn trimming() {
        assert_eq!(trim(b" \t a b \r"), b"a b");
        assert_eq!(trim(b"  "), b"");
    }
}
