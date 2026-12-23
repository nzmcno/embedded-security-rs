//! Reads `apt.conf`: names, values, scopes, lists and directives.

use crate::text::{is_blank, is_break, split_word, unquote};

/// Most parts in the whole name of an option.
const MAX_PARTS: usize = 16;
/// Most scopes that are open at the same time.
const MAX_SCOPES: usize = 16;

/// Something in the file, with its line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Event<'e, 'a> {
    Value {
        /// The parts of the name between `::`, without empty ones.
        path: &'e [&'a [u8]],
        /// The value is added to a list.
        is_item: bool,
        value: &'a [u8],
        line: u32,
    },
    /// `#clear`, with the name as it is written.
    Clear { name: &'a [u8], line: u32 },
    /// `#include`.
    Include { line: u32 },
    /// Something that cannot be read as the manual describes it.
    Broken { line: u32 },
    /// A name with too many parts, or too many scopes. After those, reading ends.
    Limit { line: u32 },
}

/// A word or a sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Quoted(&'a [u8]),
    /// The quotation mark at the end is missing on the line.
    Unclosed(&'a [u8]),
    Bare(&'a [u8]),
    /// `#clear` or `#include` with the rest of the line.
    Directive(&'a [u8]),
    Open,
    Close,
    End,
    /// `/*` without `*/`. The rest of the file is lost.
    OpenComment,
}

struct Tokens<'a> {
    rest: &'a [u8],
    line: u32,
}

impl<'a> Tokens<'a> {
    fn skip(&mut self, count: usize) -> &'a [u8] {
        let (skipped, rest) = self.rest.split_at_checked(count).unwrap_or((self.rest, b""));
        let feeds = skipped.iter().filter(|byte| **byte == b'\n').count();
        self.line = self
            .line
            .saturating_add(u32::try_from(feeds).unwrap_or(u32::MAX));
        self.rest = rest;
        skipped
    }

    fn skip_while(&mut self, is_part: impl Fn(u8) -> bool) -> &'a [u8] {
        let count = self
            .rest
            .iter()
            .position(|byte| !is_part(*byte))
            .unwrap_or(self.rest.len());
        self.skip(count)
    }

    /// The next token and the line where it begins.
    fn next(&mut self) -> Option<(Token<'a>, u32)> {
        loop {
            self.skip_while(|byte| is_blank(byte) || is_break(byte));
            let line = self.line;
            let token = match self.rest {
                [] => return None,
                [b'/', b'/', ..] => {
                    self.skip_while(|byte| !is_break(byte));
                    continue;
                }
                [b'/', b'*', ..] => {
                    self.skip(2);
                    match self.rest.windows(2).position(|pair| pair == b"*/") {
                        Some(end) => {
                            self.skip(end.saturating_add(2));
                            continue;
                        }
                        None => {
                            self.rest = b"";
                            Token::OpenComment
                        }
                    }
                }
                [b'#', ..] => {
                    let text = self.skip_while(|byte| !is_break(byte));
                    let (word, _) = split_word(text);
                    if word != b"#clear" && word != b"#include" {
                        continue;
                    }
                    Token::Directive(text)
                }
                [b'{', ..] => {
                    self.skip(1);
                    Token::Open
                }
                [b'}', ..] => {
                    self.skip(1);
                    Token::Close
                }
                [b';', ..] => {
                    self.skip(1);
                    Token::End
                }
                _ => {
                    let length = name_length(self.rest);
                    if length > 0 {
                        Token::Bare(self.skip(length))
                    } else {
                        // Everything else begins with a quotation mark.
                        self.skip(1);
                        let text = self.skip_while(|byte| byte != b'"' && !is_break(byte));
                        if self.rest.starts_with(b"\"") {
                            self.skip(1);
                            Token::Quoted(text)
                        } else {
                            Token::Unclosed(text)
                        }
                    }
                }
            };
            return Some((token, line));
        }
    }
}

/// Length of the name at the start of the text. Parts of a name can have quotation
/// marks, as in `"/cdrom/"::Mount`; they belong to it only if `::` follows them.
fn name_length(text: &[u8]) -> usize {
    let mut length = 0_usize;
    loop {
        let rest = text.get(length..).unwrap_or_default();
        let part = if let [b'"', inner @ ..] = rest {
            inner
                .iter()
                .position(|byte| *byte == b'"' || is_break(*byte))
                .filter(|end| {
                    inner
                        .get(*end..)
                        .is_some_and(|behind| behind.starts_with(b"\"::"))
                })
                .map_or(0, |end| end.saturating_add(2))
        } else {
            rest.iter()
                .position(|byte| is_blank(*byte) || is_break(*byte) || b"\"{};".contains(byte))
                .unwrap_or(rest.len())
        };
        if part == 0 {
            return length;
        }
        length = length.saturating_add(part);
    }
}

/// The part of a statement that was read.
#[derive(Clone, Copy)]
struct Statement<'a> {
    first: &'a [u8],
    is_first_quoted: bool,
    value: Option<&'a [u8]>,
    line: u32,
}

struct Reader<'a, 's, 'c> {
    path: [&'a [u8]; MAX_PARTS],
    len: usize,
    /// Length of the path before each open scope.
    scopes: [usize; MAX_SCOPES],
    depth: usize,
    statement: Option<Statement<'a>>,
    sink: &'s mut (dyn FnMut(Event<'_, 'a>) + 'c),
}

impl<'a> Reader<'a, '_, '_> {
    /// Adds the parts of a name to the path. Returns false if there are too many.
    fn enter(&mut self, name: &'a [u8]) -> bool {
        for part in Parts(Some(name)).map(unquote).filter(|part| !part.is_empty()) {
            let Some(slot) = self.path.get_mut(self.len) else {
                return false;
            };
            *slot = part;
            self.len = self.len.saturating_add(1);
        }
        true
    }

    /// Hands on the value of the statement, which stays open for a scope.
    fn emit(&mut self, statement: Statement<'a>) {
        let line = statement.line;
        let (name, value) = match statement.value {
            Some(value) => (statement.first, value),
            // `"value";` in a scope is an entry of a list.
            None if statement.is_first_quoted && self.depth > 0 => (&b""[..], statement.first),
            None => {
                (self.sink)(Event::Broken { line });
                return;
            }
        };
        let before = self.len;
        if self.enter(name) {
            let path = self.path.get(..self.len).unwrap_or_default();
            (self.sink)(Event::Value {
                path,
                is_item: name.is_empty() || name.ends_with(b"::"),
                value,
                line,
            });
        } else {
            (self.sink)(Event::Limit { line });
        }
        self.len = before;
    }

    /// Ends a statement without `;`.
    fn end_broken(&mut self) {
        if let Some(statement) = self.statement.take() {
            (self.sink)(Event::Broken {
                line: statement.line,
            });
            if statement.value.is_some() || statement.is_first_quoted {
                self.emit(statement);
            }
        }
    }

    fn word(&mut self, text: &'a [u8], is_quoted: bool, line: u32) {
        if let Some(statement) = &mut self.statement {
            let can_follow =
                statement.line == line || (is_quoted && !statement.is_first_quoted);
            if statement.value.is_none() && can_follow {
                statement.value = Some(text);
                if !is_quoted {
                    (self.sink)(Event::Broken { line });
                }
                return;
            }
        }
        // If there is still a statement, its `;` is missing.
        self.end_broken();
        self.statement = Some(Statement {
            first: text,
            is_first_quoted: is_quoted,
            value: None,
            line,
        });
    }

    /// Returns false if there are too many scopes or parts.
    fn open(&mut self, line: u32) -> bool {
        let statement = self.statement.take();
        if let Some(statement) = statement.filter(|statement| statement.value.is_some()) {
            // An option can have a value and a scope.
            self.emit(statement);
        }
        let before = self.len;
        let name: &[u8] = match statement {
            Some(statement) => statement.first,
            None => {
                (self.sink)(Event::Broken { line });
                b""
            }
        };
        let Some(slot) = self.scopes.get_mut(self.depth) else {
            return false;
        };
        *slot = before;
        self.depth = self.depth.saturating_add(1);
        self.enter(name)
    }

    fn close(&mut self, line: u32) {
        self.end_broken();
        let scope = self
            .depth
            .checked_sub(1)
            .and_then(|depth| Some((depth, *self.scopes.get(depth)?)));
        match scope {
            Some((depth, len)) => {
                self.depth = depth;
                self.len = len;
            }
            None => (self.sink)(Event::Broken { line }),
        }
    }

    fn directive(&mut self, text: &'a [u8], line: u32) {
        self.end_broken();
        let (word, rest) = split_word(text);
        if word == b"#include" {
            (self.sink)(Event::Include { line });
            return;
        }
        let name = rest.strip_suffix(b";").unwrap_or(rest);
        if name.len() == rest.len() || name.is_empty() {
            (self.sink)(Event::Broken { line });
        }
        for name in name.split(|byte| is_blank(*byte) || *byte == b';') {
            let name = unquote(name);
            if !name.is_empty() {
                (self.sink)(Event::Clear { name, line });
            }
        }
    }
}

/// The parts of a name between `::`.
pub(super) struct Parts<'a>(pub(super) Option<&'a [u8]>);

impl<'a> Iterator for Parts<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let rest = self.0?;
        match rest.windows(2).position(|pair| pair == b"::") {
            Some(at) => {
                self.0 = rest.get(at.saturating_add(2)..);
                rest.get(..at)
            }
            None => {
                self.0 = None;
                Some(rest)
            }
        }
    }
}

/// Reads a file. Damaged statements are reported and then judged as far as they can be
/// read.
pub(super) fn read<'a>(text: &'a [u8], sink: &mut dyn FnMut(Event<'_, 'a>)) {
    let mut tokens = Tokens {
        rest: text,
        line: 1,
    };
    let mut reader = Reader {
        path: [b""; MAX_PARTS],
        len: 0,
        scopes: [0; MAX_SCOPES],
        depth: 0,
        statement: None,
        sink,
    };
    while let Some((token, line)) = tokens.next() {
        match token {
            Token::Quoted(text) => reader.word(text, true, line),
            Token::Unclosed(text) => {
                (reader.sink)(Event::Broken { line });
                reader.word(text, true, line);
            }
            Token::Bare(text) => reader.word(text, false, line),
            Token::End => {
                if let Some(statement) = reader.statement.take() {
                    reader.emit(statement);
                }
            }
            Token::Open => {
                if !reader.open(line) {
                    (reader.sink)(Event::Limit { line });
                    return;
                }
            }
            Token::Close => reader.close(line),
            Token::Directive(text) => reader.directive(text, line),
            Token::OpenComment => (reader.sink)(Event::Broken { line }),
        }
    }
    reader.end_broken();
    if reader.depth > 0 {
        (reader.sink)(Event::Broken { line: tokens.line });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::String;
    use std::vec::Vec;

    fn show(text: &str) -> Vec<String> {
        let mut shown = Vec::new();
        read(text.as_bytes(), &mut |event| {
            shown.push(match event {
                Event::Value {
                    path,
                    is_item,
                    value,
                    line,
                } => {
                    let path: Vec<_> = path
                        .iter()
                        .map(|part| String::from_utf8_lossy(part).into_owned())
                        .collect();
                    let sign = if is_item { "+=" } else { "=" };
                    let value = String::from_utf8_lossy(value);
                    format!("{line}: {} {sign} {value}", path.join("/"))
                }
                Event::Clear { name, line } => {
                    format!("{line}: clear {}", String::from_utf8_lossy(name))
                }
                Event::Include { line } => format!("{line}: include"),
                Event::Broken { line } => format!("{line}: broken"),
                Event::Limit { line } => format!("{line}: limit"),
            });
        });
        shown
    }

    #[test]
    fn forms_of_the_manual() {
        assert_eq!(show("APT::Get::X \"true\";"), ["1: APT/Get/X = true"]);
        assert_eq!(
            show("APT {\n  Get {\n    X \"a b\"; Y \"\";\n  };\n  Z \"c\";\n};\nW \"d\";"),
            [
                "3: APT/Get/X = a b",
                "3: APT/Get/Y = ",
                "5: APT/Z = c",
                "7: W = d",
            ]
        );
        assert_eq!(
            show("DPkg::Pre-Invoke {\"a\"; \"b;{}\";};\nDPkg::Pre-Invoke:: \"c\";"),
            [
                "1: DPkg/Pre-Invoke += a",
                "1: DPkg/Pre-Invoke += b;{}",
                "2: DPkg/Pre-Invoke += c",
            ]
        );
        assert_eq!(
            show("APT::Update \"1\"\n{ A \"2\"; }"),
            ["1: APT/Update = 1", "2: APT/Update/A = 2"]
        );
        assert_eq!(
            show("Acquire::cdrom { \"/cdrom/\"::Mount \"foo\"; };\n\"A\" \"b\";"),
            ["1: Acquire/cdrom//cdrom//Mount = foo", "2: A = b"]
        );
        assert_eq!(
            show("A::\"/b/\"::C \"d\";\nE::\"f\";"),
            ["1: A//b//C = d", "2: E += f"]
        );
    }

    #[test]
    fn comments_and_directives() {
        assert_eq!(
            show("// A \"1\";\n# B \"2\";\n/* C \"3\";\n*/ D \"4\"; // E\nF \"//5\"; # G"),
            ["4: D = 4", "5: F = //5"]
        );
        assert_eq!(
            show("#clear A::B;\n#clear C\n#include \"/etc/x\";\n#clearing"),
            ["1: clear A::B", "2: broken", "2: clear C", "3: include"]
        );
        assert_eq!(show("A \"1\"; /* B \"2\";"), ["1: A = 1", "1: broken"]);
    }

    #[test]
    fn damaged() {
        assert_eq!(
            show("A \"1\"\nB \"2\";"),
            ["1: broken", "1: A = 1", "2: B = 2"]
        );
        // An entry of a list without `;`.
        assert_eq!(
            show("A {\n\"1\"\n\"2\";\n};"),
            ["2: broken", "2: A += 1", "3: A += 2"]
        );
        assert_eq!(show("A 1;"), ["1: broken", "1: A = 1"]);
        assert_eq!(
            show("A \"1;\nB \"2\";"),
            ["1: broken", "1: broken", "1: A = 1;", "2: B = 2"]
        );
        assert_eq!(show("A\nB \"2\";"), ["1: broken", "2: B = 2"]);
        assert_eq!(show("A { B \"1\"; "), ["1: A/B = 1", "1: broken"]);
        assert_eq!(show("A { B \"1\" };"), ["1: broken", "1: A/B = 1"]);
        assert_eq!(show("};\nA \"1\";"), ["1: broken", "2: A = 1"]);
        assert_eq!(show("{ A \"1\"; };"), ["1: broken", "1: A = 1"]);
        assert_eq!(show("\"A\";"), ["1: broken"]);
        assert_eq!(show("A;"), ["1: broken"]);
        assert_eq!(show(";;"), [""; 0]);
    }

    #[test]
    fn limits() {
        let long = "A::".repeat(17) + " \"1\";\nB \"2\";";
        assert_eq!(show(&long), ["1: limit", "2: B = 2"]);
        let longest = "A::".repeat(15) + "A \"1\";";
        assert_eq!(show(&longest).len(), 1);
        let deep = "A {".repeat(17) + " B \"1\";";
        assert_eq!(show(&deep), ["1: limit"]);
    }
}
