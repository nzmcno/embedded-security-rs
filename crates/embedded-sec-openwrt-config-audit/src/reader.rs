//! Statements of a UCI text.

use crate::finding::{Finding, FindingKind, Report, Severity, Tally};
use crate::text::{is_blank, Text};

pub(crate) enum Statement<'a> {
    Package(Text<'a>),
    Section {
        kind: Text<'a>,
        name: Option<Text<'a>>,
    },
    Setting {
        key: Text<'a>,
        value: Text<'a>,
        list: bool,
    },
}

/// Position in the text.
#[derive(Clone, Copy)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
    line: u32,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(text: &'a [u8]) -> Self {
        Self {
            rest: text,
            line: 1,
        }
    }

    /// The next statement and its line. Statements that cannot be read are
    /// reported and passed over.
    pub(crate) fn statement(&mut self, report: &mut dyn Report) -> Option<(u32, Statement<'a>)> {
        loop {
            self.skip_to_word()?;
            let line = self.line;
            let mut words: [Option<Text<'a>>; 3] = [None; 3];
            let mut count = 0usize;
            loop {
                self.skip_blanks();
                match self.rest {
                    [] | [b'\n' | b'#', ..] => break,
                    [b';', ..] => {
                        report.add(Finding::new(Severity::Medium, FindingKind::Semicolon).at(line));
                        self.advance(1);
                        break;
                    }
                    _ => {}
                }
                let word = self.word(report);
                if let Some(slot) = words.get_mut(count) {
                    *slot = Some(word);
                }
                count = count.saturating_add(1);
            }
            let statement = match words {
                _ if count > words.len() => None,
                [Some(word), Some(name), None] if word.is("package") => {
                    Some(Statement::Package(name))
                }
                [Some(word), Some(kind), name] if word.is("config") && !kind.is_empty() => {
                    Some(Statement::Section { kind, name })
                }
                [Some(word), Some(key), Some(value)] if word.is("option") || word.is("list") => {
                    Some(Statement::Setting {
                        key,
                        value,
                        list: word.is("list"),
                    })
                }
                _ => None,
            };
            match statement {
                Some(statement) => return Some((line, statement)),
                // Only a semicolon.
                None if count == 0 => {}
                None => report.add(Finding::new(Severity::High, FindingKind::Syntax).at(line)),
            }
        }
    }

    /// Passes over empty lines and comments. `None` at the end of the text.
    fn skip_to_word(&mut self) -> Option<()> {
        loop {
            self.skip_blanks();
            match self.rest {
                [] => return None,
                [b'\n', ..] => self.advance(1),
                [b'#', ..] => {
                    let end = self.rest.iter().position(|byte| *byte == b'\n');
                    self.advance(end.unwrap_or(self.rest.len()));
                }
                _ => return Some(()),
            }
        }
    }

    /// Passes over white space and continued lines.
    fn skip_blanks(&mut self) {
        loop {
            match self.rest {
                [byte, ..] if is_blank(*byte) => self.advance(1),
                [b'\\', b'\n', ..] => self.advance(2),
                _ => return,
            }
        }
    }

    fn word(&mut self, report: &mut dyn Report) -> Text<'a> {
        let scan = Text::scan(self.rest);
        if scan.open {
            report.add(Finding::new(Severity::High, FindingKind::QuoteOpen).at(self.line));
        } else if scan.multiline {
            report.add(Finding::new(Severity::Medium, FindingKind::QuoteOverLines).at(self.line));
        }
        self.advance(scan.used);
        scan.text
    }

    fn advance(&mut self, count: usize) {
        let passed = self.rest.get(..count).unwrap_or(self.rest);
        let lines = passed.iter().filter(|byte| **byte == b'\n').count();
        self.line = self
            .line
            .saturating_add(u32::try_from(lines).unwrap_or(u32::MAX));
        self.rest = self.rest.get(count..).unwrap_or_default();
    }
}

/// Reports characters that make a text look different from what is read.
/// Returns the text to read, or `None` for UTF-16.
pub(crate) fn check_characters<'a>(text: &'a [u8], report: &mut dyn Report) -> Option<&'a [u8]> {
    if matches!(text, [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..]) {
        report.add(Finding::new(Severity::High, FindingKind::Utf16));
        return None;
    }
    let text = match text {
        [0xEF, 0xBB, 0xBF, rest @ ..] => {
            report.add(Finding::new(Severity::Medium, FindingKind::ByteOrderMark).at(1));
            rest
        }
        _ => text,
    };
    let mut line = 1u32;
    let mut returns = Tally::NONE;
    let mut misleading = Tally::NONE;
    let mut rest = text;
    while let [_, tail @ ..] = rest {
        match rest {
            [b'\n', ..] => line = line.saturating_add(1),
            [b'\r', b'\n', ..] => returns.add(line),
            [b'\t', ..] => {}
            // Control characters of ASCII and ISO 8859, ARABIC LETTER MARK, LRM,
            // RLM, line and paragraph separator, embeddings, overrides, isolates.
            [0x00..=0x1F | 0x7F, ..]
            | [0xC2, 0x80..=0x9F, ..]
            | [0xD8, 0x9C, ..]
            | [0xE2, 0x80, 0x8E | 0x8F | 0xA8..=0xAE, ..]
            | [0xE2, 0x81, 0xA6..=0xA9, ..] => misleading.add(line),
            _ => {}
        }
        rest = tail;
    }
    returns.report(Severity::Low, FindingKind::CarriageReturn, report);
    misleading.report(Severity::Medium, FindingKind::MisleadingCharacter, report);
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Findings;
    use std::format;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    fn read(text: &str) -> (Vec<String>, Vec<(FindingKind, Option<u32>)>) {
        let show = |text: Text<'_>| String::from_utf8(text.bytes().collect()).unwrap();
        let mut findings = Findings::<16>::new();
        let mut reader = Reader::new(text.as_bytes());
        let mut statements = Vec::new();
        while let Some((line, statement)) = reader.statement(&mut findings) {
            statements.push(match statement {
                Statement::Package(name) => format!("{line} package {}", show(name)),
                Statement::Section { kind, name } => {
                    format!("{line} config {} {}", show(kind), name.map_or("-".into(), show))
                }
                Statement::Setting { key, value, list } => {
                    format!("{line} {list} {}={}", show(key), show(value))
                }
            });
        }
        let findings = findings.iter().map(|f| (f.kind, f.line)).collect();
        (statements, findings)
    }

    #[test]
    fn statements_and_lines() {
        let (statements, findings) = read(
            "package firewall\n\n# note\nconfig zone 'a'\n\toption  name\t\"b c\" # x\n\
             list network wan\nconfig 'rule'\noption \\\n target\\\n  DROP",
        );
        assert_eq!(
            statements,
            [
                "1 package firewall",
                "4 config zone a",
                "5 false name=b c",
                "6 true network=wan",
                "7 config rule -",
                "8 false target=DROP",
            ]
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn unreadable_statements() {
        for text in [
            "option name",
            "option a b c",
            "config",
            "config ''",
            "config a b c",
            "package",
            "Option a b",
            "o a b",
            "optiona b",
        ] {
            let (statements, findings) = read(text);
            assert!(statements.is_empty(), "{text}");
            assert_eq!(findings, [(FindingKind::Syntax, Some(1))], "{text}");
        }
        // The next line is read again.
        let (statements, findings) = read("option a\noption b c");
        assert_eq!(statements, ["2 false b=c"]);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn quotes_over_lines() {
        let (statements, findings) = read("option a 'b\nc'\noption d e");
        assert_eq!(statements, ["1 false a=b\nc", "3 false d=e"]);
        assert_eq!(findings, [(FindingKind::QuoteOverLines, Some(1))]);
        let (statements, findings) = read("option a b\noption c 'd\noption e f\n");
        assert_eq!(statements, ["1 false a=b", "2 false c=d\noption e f\n"]);
        assert_eq!(findings, [(FindingKind::QuoteOpen, Some(2))]);
    }

    #[test]
    fn semicolons() {
        let (statements, findings) = read("option a b;option c d;\n;\n");
        assert_eq!(statements, ["1 false a=b", "1 false c=d"]);
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|f| f.0 == FindingKind::Semicolon));
    }

    #[test]
    fn characters() {
        let check = |text: &[u8]| {
            let mut findings = Findings::<4>::new();
            let rest = check_characters(text, &mut findings).map(<[u8]>::len);
            let kinds: Vec<_> = findings.iter().map(|f| (f.kind, f.line, f.count)).collect();
            (rest, kinds)
        };
        assert_eq!(check("a\tb \u{e4}\u{1f600}\n".as_bytes()), (Some(11), Vec::new()));
        assert_eq!(check(b"\xFF\xFEa\0"), (None, vec![(FindingKind::Utf16, None, 1)]));
        assert_eq!(
            check(b"\xEF\xBB\xBFab"),
            (Some(2), vec![(FindingKind::ByteOrderMark, Some(1), 1)])
        );
        assert_eq!(
            check(b"a\r\nb\r\n"),
            (Some(6), vec![(FindingKind::CarriageReturn, Some(1), 2)])
        );
        for text in ["a\nb\u{202e}", "a\nb\rc", "a\n\0", "a\n\u{85}", "a\n\u{2066}"] {
            assert_eq!(
                check(text.as_bytes()).1,
                [(FindingKind::MisleadingCharacter, Some(2), 1)],
                "{text:?}"
            );
        }
    }
}
