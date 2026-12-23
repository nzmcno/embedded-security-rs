//! Reads the format of `strongswan.conf` and `swanctl.conf`: sections in curly
//! brackets with `name = value`.

use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::policy::{Format, Policy, Source};
use crate::reader;
use crate::table::{Table, ROOT};
use crate::text;

/// Reads all texts of one format into a table, in the order in which they are given.
pub(crate) fn read<'a>(
    table: &mut Table<'a>,
    sources: &[Source<'a>],
    format: Format,
    policy: &Policy,
    report: &mut dyn Report,
) {
    for (file, source) in sources.iter().enumerate() {
        if source.format == format {
            read_one(table, file, *source, policy, report);
        }
    }
}

fn read_one<'a>(
    table: &mut Table<'a>,
    file: usize,
    source: Source<'a>,
    policy: &Policy,
    report: &mut dyn Report,
) {
    let mut scanner = Scanner {
        rest: reader::body(source.text),
        file,
        line: 1,
    };
    let mut section = ROOT;
    // Sections that were opened in this text, and those of them that are not in the
    // table, because it is full.
    let mut depth = 0_usize;
    let mut skipped = 0_usize;
    for part in source.section.split('.').filter(|part| !part.is_empty()) {
        match table.open(section, part.as_bytes(), scanner.place()) {
            Some((inner, _)) if skipped == 0 => section = inner,
            _ => skipped = 1,
        }
    }
    let is_outside = skipped > 0;

    loop {
        scanner.skip_space();
        let place = scanner.place();
        let Some(first) = scanner.peek() else {
            break;
        };
        if first == b'}' {
            scanner.advance(1);
            if depth == 0 {
                report.add(Finding::new(Severity::High, FindingKind::BraceUnmatched).at(place));
                continue;
            }
            depth -= 1;
            if skipped > usize::from(is_outside) {
                skipped -= 1;
            } else if !is_outside {
                section = table.parent(section);
            }
            continue;
        }

        let name = scanner.name();
        if name.is_empty() && first != b'{' {
            report.add(Finding::new(Severity::Medium, FindingKind::LineMalformed).at(place));
            scanner.junk();
            continue;
        }
        scanner.skip_blank();
        if name == b"include" && !matches!(scanner.peek(), Some(b'=' | b'{' | b':')) {
            scanner.junk();
            report.add(Finding::new(policy.further_file(), FindingKind::Include).at(place));
            continue;
        }
        if name.contains(&b'.') {
            report.add(Finding::new(Severity::Medium, FindingKind::NameWithDot).at(place));
        }
        let mut references = None;
        if scanner.peek() == Some(b':') {
            scanner.advance(1);
            references = Some(scanner.references());
        }
        if references.is_none() && scanner.peek() == Some(b'=') {
            scanner.advance(1);
            let value = scanner.value(report);
            if skipped == 0 {
                if let Some(earlier) = table.set(section, name, value, place) {
                    let kind = FindingKind::SettingRepeated;
                    report.add(Finding::new(Severity::Low, kind).at(place).related(earlier));
                }
            }
            continue;
        }
        if !scanner.skip_to_brace() {
            report.add(Finding::new(Severity::Medium, FindingKind::LineMalformed).at(place));
            scanner.junk();
            continue;
        }
        if name.is_empty() {
            report.add(Finding::new(Severity::Medium, FindingKind::LineMalformed).at(place));
        }
        depth += 1;
        if skipped > 0 {
            skipped += 1;
            continue;
        }
        let Some((inner, is_new)) = table.open(section, name, place) else {
            skipped = 1;
            continue;
        };
        if !is_new && format_reports_repeats(source.format) && section != ROOT {
            let kind = FindingKind::SectionRepeated;
            let earlier = table.place(inner);
            report.add(Finding::new(Severity::Low, kind).at(place).related(earlier));
        }
        if references.is_some_and(|references| !table.refer(inner, references)) {
            report.add(Finding::new(Severity::Medium, FindingKind::LineMalformed).at(place));
        }
        section = inner;
    }
    if depth > 0 {
        let end = scanner.place();
        report.add(Finding::new(Severity::High, FindingKind::BraceUnmatched).at(end));
    }
}

/// The files of `strongswan.d` repeat sections all the time. In `swanctl.conf`, a
/// connection was probably copied and not renamed.
const fn format_reports_repeats(format: Format) -> bool {
    matches!(format, Format::Swanctl)
}

#[derive(Clone, Copy)]
struct Scanner<'a> {
    rest: &'a [u8],
    file: usize,
    line: u32,
}

impl<'a> Scanner<'a> {
    const fn place(&self) -> Place {
        Place {
            file: self.file,
            line: self.line,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// Moves on inside a line.
    fn advance(&mut self, count: usize) {
        self.rest = self.rest.get(count..).unwrap_or(&[]);
    }

    /// Takes everything before the first byte that ends it.
    fn take_until(&mut self, ends: impl Fn(u8) -> bool) -> &'a [u8] {
        let end = self
            .rest
            .iter()
            .position(|byte| ends(*byte))
            .unwrap_or(self.rest.len());
        let taken = self.rest.get(..end).unwrap_or(self.rest);
        self.advance(end);
        taken
    }

    /// Skips white space in the line.
    fn skip_blank(&mut self) {
        self.take_until(|byte| !text::is_blank(byte));
    }

    /// Skips white space, comments and the ends of lines.
    fn skip_space(&mut self) {
        loop {
            self.skip_blank();
            match self.peek() {
                Some(b'\n') => {
                    self.advance(1);
                    self.line = self.line.saturating_add(1);
                }
                Some(b'#') => {
                    self.take_until(|byte| byte == b'\n');
                }
                _ => break,
            }
        }
    }

    /// Goes past the bracket that opens a section, if it comes next. It may stand on a
    /// later line.
    fn skip_to_brace(&mut self) -> bool {
        let mut ahead = *self;
        ahead.skip_space();
        let is_there = ahead.peek() == Some(b'{');
        if is_there {
            ahead.advance(1);
            *self = ahead;
        }
        is_there
    }

    fn name(&mut self) -> &'a [u8] {
        self.take_until(|byte| {
            text::is_blank(byte)
                || matches!(byte, b'\n' | b'{' | b'}' | b'=' | b':' | b',' | b'"' | b'#')
        })
    }

    fn references(&mut self) -> &'a [u8] {
        let references = self.take_until(|byte| matches!(byte, b'\n' | b'{' | b'}' | b'=' | b'#'));
        text::trim(references)
    }

    /// Skips what cannot be read, up to the end of the line or of the section.
    fn junk(&mut self) {
        self.take_until(|byte| matches!(byte, b'\n' | b'}'));
    }

    fn value(&mut self, report: &mut dyn Report) -> &'a [u8] {
        self.skip_blank();
        let place = self.place();
        let mut add = |severity, kind| report.add(Finding::new(severity, kind).at(place));
        if let [b'"', quoted @ ..] = self.rest {
            if let Some(end) = text::quote_end(quoted) {
                let value = quoted.get(..end).unwrap_or(&[]);
                // Both quotes.
                self.advance(end.saturating_add(2));
                self.skip_blank();
                match self.peek() {
                    None | Some(b'\n' | b'#') => {}
                    Some(b'}') => add(Severity::Medium, FindingKind::BraceInValue),
                    Some(_) => {
                        add(Severity::Medium, FindingKind::LineMalformed);
                        self.junk();
                    }
                }
                return text::trim(value);
            }
            add(Severity::High, FindingKind::QuoteOpen);
            self.advance(1);
        }
        let mut length = 0;
        let mut inner = 0_usize;
        let mut has_brace = false;
        let mut has_quote = false;
        let mut previous = b' ';
        for byte in self.rest {
            match byte {
                b'\n' => break,
                b'#' => {
                    if !text::is_blank(previous) {
                        add(Severity::Low, FindingKind::HashInValue);
                    }
                    break;
                }
                b'{' => {
                    has_brace = true;
                    inner += 1;
                }
                b'}' => {
                    has_brace = true;
                    if inner == 0 {
                        break;
                    }
                    inner -= 1;
                }
                b'"' => has_quote = true,
                _ => {}
            }
            previous = *byte;
            length += 1;
        }
        if has_brace {
            add(Severity::Medium, FindingKind::BraceInValue);
        }
        if has_quote {
            add(Severity::Medium, FindingKind::LineMalformed);
        }
        let value = self.rest.get(..length).unwrap_or(&[]);
        self.advance(length);
        text::trim(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Findings;
    use crate::table::Section;
    use std::string::{String, ToString};
    use std::vec::Vec;

    /// All settings with their full name and line, and the codes of the findings.
    fn parse(text: &str, section: &str) -> (Vec<String>, Vec<String>) {
        let sources = [Source::new(Format::Swanctl, text.as_bytes()).within(section)];
        let mut table = Table::new();
        let mut findings = Findings::<16>::new();
        read(&mut table, &sources, Format::Swanctl, &Policy::new(), &mut findings);
        let mut settings = Vec::new();
        collect(&table, ROOT, "", &mut settings);
        let codes = findings
            .iter()
            .map(|finding| {
                let line = finding.place.map_or(0, |place| place.line);
                std::format!("{line} {}", finding.kind.code())
            })
            .collect();
        (settings, codes)
    }

    fn collect(table: &Table<'_>, section: Section, prefix: &str, result: &mut Vec<String>) {
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).to_string();
        for setting in table.settings_of(section) {
            let (key, value) = (text(setting.key), text(setting.value));
            result.push(std::format!("{} {prefix}{key}={value}", setting.place.line));
        }
        for (name, view) in table.children(table.view(section)) {
            let inner = view.sections().next().expect("the section itself");
            collect(table, inner, &std::format!("{prefix}{}.", text(name)), result);
        }
    }

    #[track_caller]
    fn check(text: &str, settings: &[&str], codes: &[&str]) {
        let (found, findings) = parse(text, "");
        assert_eq!(found, settings, "{text}");
        assert_eq!(findings, codes, "{text}");
    }

    #[test]
    fn well_formed() {
        check(
            "# comment {\na {\n  b = c d # comment\n\n  e\n  {\n f=\" g # h \"\n}\n i =\n}\nj {}\nk { }\n",
            &["3 a.b=c d", "9 a.i=", "7 a.e.f=g # h"],
            &[],
        );
        check("a : b.c , d {\n x = 1\n}\n", &["2 a.x=1"], &[]);
        check("a {\n x = \"1\\\"2\" # c\r\n}", &["2 a.x=1\\\"2"], &[]);
        check("", &[], &[]);
    }

    #[test]
    fn repeated() {
        check(
            "a {\n b {\n  x = 1\n }\n b {\n  x = 2\n }\n}\na {\n}\n",
            &["6 a.b.x=2"],
            &["5 IPS-SECTION-REPEATED", "6 IPS-SETTING-REPEATED"],
        );
    }

    #[test]
    fn malformed() {
        check("a {\n b = c }\nd = e\n", &["3 d=e", "2 a.b=c"], &["2 IPS-BRACE-IN-VALUE"]);
        check("a {\n b = \"c\" }\nd = e\n", &["3 d=e", "2 a.b=c"], &["2 IPS-BRACE-IN-VALUE"]);
        check("b = ${c}d\n", &["1 b=${c}d"], &["1 IPS-BRACE-IN-VALUE"]);
        check("a {\n b = c\n", &["2 a.b=c"], &["3 IPS-BRACE-UNMATCHED"]);
        check("}\nb = c\n", &["2 b=c"], &["1 IPS-BRACE-UNMATCHED"]);
        check("b = \"c\nd = e\n", &["1 b=c", "2 d=e"], &["1 IPS-QUOTE-OPEN"]);
        check("b = \"c\" d\ne = f\n", &["1 b=c", "2 e=f"], &["1 IPS-LINE-MALFORMED"]);
        check("b = c \"d\"\n", &["1 b=c \"d\""], &["1 IPS-LINE-MALFORMED"]);
        check("b = c#d\n", &["1 b=c"], &["1 IPS-HASH-IN-VALUE"]);
        check("b c\nd = e\n", &["2 d=e"], &["1 IPS-LINE-MALFORMED"]);
        check("a { b }\nd = e\n", &["2 d=e"], &["1 IPS-LINE-MALFORMED"]);
        check("= c\nd = e\n", &["2 d=e"], &["1 IPS-LINE-MALFORMED"]);
        check("a : b = c\nd = e\n", &["2 d=e"], &["1 IPS-LINE-MALFORMED"]);
        check("{\n b = c\n}\nd = e\n", &["4 d=e", "2 .b=c"], &["1 IPS-LINE-MALFORMED"]);
        check("a.b = c\n", &["1 a.b=c"], &["1 IPS-NAME-WITH-DOT"]);
        check("include a/*.conf\nd = e\n", &["2 d=e"], &["1 IPS-INCLUDE"]);
        check("include = c\n", &["1 include=c"], &[]);
    }

    #[test]
    fn a_text_inside_a_section() {
        let (settings, codes) = parse("x {\n b = c\n}\n}\nd = e\n", "a.b");
        assert_eq!(settings, ["5 a.b.d=e", "2 a.b.x.b=c"]);
        assert_eq!(codes, ["4 IPS-BRACE-UNMATCHED"]);
    }

    #[test]
    fn sections_beyond_the_table() {
        let mut text = String::new();
        for index in 0..200 {
            text += &std::format!("s{index} {{\n x {{\n  y = 1\n }}\n}}\n");
        }
        text += "s0 {\n z = 1\n}\n";
        let (settings, codes) = parse(&text, "");
        // 159 places next to the unnamed section: 79 pairs and one alone.
        assert_eq!(settings.len(), 80);
        assert!(settings.contains(&"1002 s0.z=1".to_string()));
        assert!(codes.is_empty());
    }
}
