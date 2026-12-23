//! Splits the text of `exports` into paths, default options and clients.
//!
//! What the manual leaves open is reported here: quotes and `#` at unusual places, words
//! that are cut, brackets that do not fit.

use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::text::is_blank;

/// A part of one entry. Lists of options can still have blanks and continued lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event<'a> {
    /// Begins an entry.
    Path { path: &'a [u8], line: u32 },
    Defaults { list: &'a [u8], line: u32 },
    Client {
        name: &'a [u8],
        /// `None` without brackets.
        list: Option<&'a [u8]>,
        line: u32,
        /// The word before was a client without brackets.
        after_bare_client: bool,
    },
    /// Ends an entry.
    End,
}

/// What stood between two words.
#[derive(Clone, Copy, Default)]
struct Gap {
    blank: bool,
    cut: bool,
}

pub(crate) struct Reader<'a> {
    file: usize,
    text: &'a [u8],
    at: usize,
    line: u32,
    in_entry: bool,
    bare_client: bool,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(file: usize, text: &'a [u8]) -> Self {
        Self {
            file,
            text,
            at: 0,
            line: 1,
            in_entry: false,
            bare_client: false,
        }
    }

    pub(crate) fn next(&mut self, report: &mut Report<'_>) -> Option<Event<'a>> {
        while !self.in_entry {
            self.skip_blanks(report);
            match self.peek()? {
                b'\n' => self.pass_line_end(),
                b'#' => self.comment(report),
                _ => {
                    let line = self.line;
                    if let Some(path) = self.path(report) {
                        self.in_entry = true;
                        self.bare_client = false;
                        return Some(Event::Path { path, line });
                    }
                }
            }
        }
        let gap = self.skip_blanks(report);
        let next = self.peek();
        if gap.cut && !gap.blank && !matches!(next, None | Some(b'\n')) {
            self.report(FindingKind::Continuation, report);
        }
        Some(match next {
            None | Some(b'\n') => {
                self.in_entry = false;
                Event::End
            }
            Some(b'#') => {
                if !gap.blank && !gap.cut {
                    self.report(FindingKind::Hash, report);
                }
                self.comment(report);
                self.in_entry = false;
                Event::End
            }
            Some(b'-') => {
                self.at = self.at.saturating_add(1);
                self.bare_client = false;
                let line = self.line;
                let list = self.word(false, report);
                Event::Defaults { list, line }
            }
            Some(_) => self.client(report),
        })
    }

    fn client(&mut self, report: &mut Report<'_>) -> Event<'a> {
        let line = self.line;
        let after_bare_client = self.bare_client;
        let name = self.word(true, report);
        let list = (self.peek() == Some(b'(')).then(|| self.brackets(report));
        self.bare_client = list.is_none();
        Event::Client {
            name,
            list,
            line,
            after_bare_client,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn slice(&self, start: usize, end: usize) -> &'a [u8] {
        self.text.get(start..end).unwrap_or_default()
    }

    fn report(&self, kind: FindingKind, report: &mut Report<'_>) {
        report(Finding::new(Severity::Medium, kind).at(Place::new(self.file, self.line)));
    }

    /// Where the text goes on behind a backslash at the end of a line. The end of the
    /// file counts as the end of a line.
    fn continuation(&self) -> Option<usize> {
        let rest = self.text.get(self.at..)?.strip_prefix(b"\\")?;
        let length = match rest {
            [] => 1,
            [b'\n', ..] => 2,
            [b'\r', b'\n', ..] | [b'\r'] => 3,
            _ => return None,
        };
        Some(self.at.saturating_add(length).min(self.text.len()))
    }

    /// Passes a continuation, if there is one here.
    fn pass_continuation(&mut self, report: &mut Report<'_>) -> bool {
        let Some(next) = self.continuation() else {
            return false;
        };
        if next == self.text.len() {
            report(
                Finding::new(Severity::Low, FindingKind::ContinuationAtEnd)
                    .at(Place::new(self.file, self.line)),
            );
        }
        if self.slice(self.at, next).ends_with(b"\n") {
            self.line = self.line.saturating_add(1);
        }
        self.at = next;
        true
    }

    fn pass_line_end(&mut self) {
        self.at = self.at.saturating_add(1);
        self.line = self.line.saturating_add(1);
    }

    fn skip_blanks(&mut self, report: &mut Report<'_>) -> Gap {
        let mut gap = Gap::default();
        loop {
            if self.peek().is_some_and(is_blank) {
                self.at = self.at.saturating_add(1);
                gap.blank = true;
            } else if self.pass_continuation(report) {
                gap.cut = true;
            } else {
                return gap;
            }
        }
    }

    /// Passes a comment, but not the end of its line.
    fn comment(&mut self, report: &mut Report<'_>) {
        let rest = self.text.get(self.at..).unwrap_or_default();
        let length = rest
            .iter()
            .position(|byte| *byte == b'\n')
            .unwrap_or(rest.len());
        let comment = rest.get(..length).unwrap_or_default();
        let comment = comment.strip_suffix(b"\r").unwrap_or(comment);
        if comment.ends_with(b"\\") {
            self.report(FindingKind::CommentContinued, report);
        }
        self.at = self.at.saturating_add(length);
    }

    /// `None` after a quote without an end; the line is passed then.
    fn path(&mut self, report: &mut Report<'_>) -> Option<&'a [u8]> {
        if self.peek() != Some(b'"') {
            return Some(self.word(true, report));
        }
        self.at = self.at.saturating_add(1);
        let start = self.at;
        loop {
            match self.peek() {
                None | Some(b'\n') => {
                    report(
                        Finding::new(Severity::High, FindingKind::QuoteOpen)
                            .at(Place::new(self.file, self.line)),
                    );
                    return None;
                }
                Some(b'"') => break,
                Some(b'#') => {
                    self.report(FindingKind::Hash, report);
                    self.at = self.at.saturating_add(1);
                }
                Some(_) => {
                    if self.continuation().is_some() {
                        self.report(FindingKind::Continuation, report);
                        self.pass_continuation(report);
                    } else {
                        self.at = self.at.saturating_add(1);
                    }
                }
            }
        }
        let path = self.slice(start, self.at);
        self.at = self.at.saturating_add(1);
        if !self.at_word_end() {
            self.report(FindingKind::Quote, report);
        }
        Some(path)
    }

    fn at_word_end(&self) -> bool {
        match self.peek() {
            None | Some(b'\n' | b'#') => true,
            Some(byte) => is_blank(byte) || self.continuation().is_some(),
        }
    }

    /// Up to the next blank, comment or end of a line, and perhaps bracket.
    fn word(&mut self, stop_at_bracket: bool, report: &mut Report<'_>) -> &'a [u8] {
        let start = self.at;
        let mut has_quote = false;
        while !self.at_word_end() {
            match self.peek() {
                Some(b'(') if stop_at_bracket => break,
                Some(b'"') => has_quote = true,
                _ => {}
            }
            self.at = self.at.saturating_add(1);
        }
        if has_quote {
            self.report(FindingKind::Quote, report);
        }
        self.slice(start, self.at)
    }

    /// The text between brackets. Stands on the opening one.
    fn brackets(&mut self, report: &mut Report<'_>) -> &'a [u8] {
        self.at = self.at.saturating_add(1);
        let start = self.at;
        let mut has_blank = false;
        let list = loop {
            match self.peek() {
                None | Some(b'\n' | b'#') => {
                    self.report(FindingKind::Brackets, report);
                    break self.slice(start, self.at);
                }
                Some(b')') => {
                    let list = self.slice(start, self.at);
                    self.at = self.at.saturating_add(1);
                    // A # is reported by `next`.
                    if !self.at_word_end() {
                        self.report(FindingKind::Brackets, report);
                    }
                    break list;
                }
                Some(byte) => {
                    if is_blank(byte) {
                        has_blank = true;
                        self.at = self.at.saturating_add(1);
                    } else if self.pass_continuation(report) {
                        has_blank = true;
                    } else {
                        self.at = self.at.saturating_add(1);
                    }
                }
            }
        };
        if has_blank {
            self.report(FindingKind::BlankInBrackets, report);
        }
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    /// Parts of the text and findings, in short form.
    fn read(text: &str) -> String {
        let mut parts: Vec<String> = Vec::new();
        let mut reader = Reader::new(0, text.as_bytes());
        loop {
            let mut findings: Vec<String> = Vec::new();
            let event = reader.next(&mut |finding| {
                let line = finding.place.and_then(|place| place.line).unwrap_or(0);
                findings.push(std::format!("!{}:{line}", &finding.kind.code()[4..]));
            });
            parts.append(&mut findings);
            let show = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
            parts.push(match event {
                None => return parts.join(" "),
                Some(Event::Path { path, line }) => std::format!("P:{line}<{}>", show(path)),
                Some(Event::Defaults { list, line }) => std::format!("D:{line}<{}>", show(list)),
                Some(Event::Client {
                    name,
                    list,
                    line,
                    after_bare_client,
                }) => std::format!(
                    "{}:{line}<{}>{}",
                    if after_bare_client { "c" } else { "C" },
                    show(name),
                    list.map_or(String::new(), |list| std::format!("({})", show(list)))
                ),
                Some(Event::End) => String::from("."),
            });
        }
    }

    #[test]
    fn entries() {
        assert_eq!(read(""), "");
        assert_eq!(read("\n # x\n\t\n"), "");
        assert_eq!(read("/a b(rw)"), "P:1</a> C:1<b>(rw) .");
        assert_eq!(
            read("/a -ro,sync b c(rw) # x\n/d *()\n"),
            "P:1</a> D:1<ro,sync> C:1<b> c:1<c>(rw) . P:2</d> C:2<*>() ."
        );
        assert_eq!(read("/a b (rw)"), "P:1</a> C:1<b> c:1<>(rw) .");
        assert_eq!(read("/a (rw)"), "P:1</a> C:1<>(rw) .");
        assert_eq!(read("/a(rw)"), "P:1</a> C:1<>(rw) .");
        assert_eq!(read("/a"), "P:1</a> .");
        assert_eq!(read("/a - ro"), "P:1</a> D:1<> C:1<ro> .");
    }

    #[test]
    fn continued_lines() {
        assert_eq!(read("/a \\\n  b(rw) \\\n  c(ro)\n/d e"), "P:1</a> C:2<b>(rw) C:3<c>(ro) . P:4</d> C:4<e> .");
        assert_eq!(read("/a \\\r\n b\r\n"), "P:1</a> C:2<b> .");
        assert_eq!(read("/a b\\\n(rw)"), "P:1</a> C:1<b> !CONTINUATION:2 c:2<>(rw) .");
        assert_eq!(read("/a b(rw,\\\nsync)"), "P:1</a> !BLANK-IN-BRACKETS:2 C:1<b>(rw,\\\nsync) .");
        assert_eq!(read("/a b \\"), "P:1</a> C:1<b> !CONTINUATION-END:1 .");
        assert_eq!(read("/a b \\\n"), "P:1</a> C:1<b> !CONTINUATION-END:1 .");
        assert_eq!(read("# x \\\n/a b"), "!COMMENT-CONTINUED:1 P:2</a> C:2<b> .");
        // No continuation: a blank stands behind the backslash.
        assert_eq!(read("/a b \\ \nc"), "P:1</a> C:1<b> c:1<\\> . P:2<c> .");
    }

    #[test]
    fn quotes() {
        assert_eq!(read("\"/a b\" c"), "P:1</a b> C:1<c> .");
        assert_eq!(read("\"/a b\"(rw)"), "!QUOTE:1 P:1</a b> C:1<>(rw) .");
        assert_eq!(read("\"/a b c(rw)\n/d e"), "!QUOTE-OPEN:1 P:2</d> C:2<e> .");
        assert_eq!(read("\"/a\\\nb\" c"), "!CONTINUATION:1 P:1</a\\\nb> C:2<c> .");
        assert_eq!(read("\"/a\\"), "!CONTINUATION:1 !CONTINUATION-END:1 !QUOTE-OPEN:1");
        assert_eq!(read("/a \"b\"(rw)"), "P:1</a> !QUOTE:1 C:1<\"b\">(rw) .");
        assert_eq!(read("\"/a#\" b"), "!HASH:1 P:1</a#> C:1<b> .");
    }

    #[test]
    fn comments_in_words() {
        assert_eq!(read("/a#b *(rw)"), "P:1</a> !HASH:1 .");
        assert_eq!(read("/a b(rw)#c"), "P:1</a> C:1<b>(rw) !HASH:1 .");
        assert_eq!(read("/a b(rw#c)"), "P:1</a> !BRACKETS:1 C:1<b>(rw) !HASH:1 .");
    }

    #[test]
    fn brackets() {
        assert_eq!(read("/a b(rw, sync)"), "P:1</a> !BLANK-IN-BRACKETS:1 C:1<b>(rw, sync) .");
        assert_eq!(read("/a b(rw\n/c d"), "P:1</a> !BRACKETS:1 C:1<b>(rw) . P:2</c> C:2<d> .");
        assert_eq!(read("/a b(rw)c(ro)"), "P:1</a> !BRACKETS:1 C:1<b>(rw) C:1<c>(ro) .");
        assert_eq!(read("/a b)"), "P:1</a> C:1<b)> .");
    }
}
