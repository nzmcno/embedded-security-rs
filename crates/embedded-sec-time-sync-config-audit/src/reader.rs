//! Lines of the texts, without comments, and checks of their characters.

use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};
use crate::policy::Program;
use crate::text;

const UTF8_MARK: &[u8] = b"\xEF\xBB\xBF";

/// What counts as a comment.
#[derive(Clone, Copy)]
pub(crate) enum Syntax {
    /// Lines that start with one of four characters.
    Chrony,
    /// Everything after `#`.
    Ntp,
    /// Lines that start with `#` or `;`.
    Systemd,
    /// No comments.
    Arguments,
}

impl Syntax {
    /// Syntax of the text at this index.
    pub(crate) const fn of(program: Program, file: usize) -> Self {
        match program {
            Program::Chrony => Self::Chrony,
            Program::Ntpd | Program::Ntpsec => Self::Ntp,
            Program::Timesyncd => Self::Systemd,
            Program::BusyboxNtpd if file == 0 => Self::Arguments,
            Program::BusyboxNtpd => Self::Ntp,
        }
    }

    /// The line without comments and without white space at the ends. Empty if
    /// nothing is left.
    pub(crate) fn content(self, line: &[u8]) -> &[u8] {
        let line = text::trim(line);
        match (self, line) {
            (Self::Chrony, [b'!' | b';' | b'#' | b'%', ..]) => &[],
            (Self::Systemd, [b';' | b'#', ..]) => &[],
            (Self::Ntp, _) => {
                let end = line.iter().position(|byte| *byte == b'#');
                text::trim(end.and_then(|end| line.get(..end)).unwrap_or(line))
            }
            _ => line,
        }
    }
}

/// The lines of one text with their numbers.
fn numbered<'a>(file: usize, text: &'a [u8]) -> impl Iterator<Item = (Place, &'a [u8])> + 'a {
    let text = text.strip_prefix(UTF8_MARK).unwrap_or(text);
    let numbers = (1..u32::MAX).chain(core::iter::repeat(u32::MAX));
    numbers
        .zip(text.split(|byte| *byte == b'\n'))
        .map(move |(line, raw)| (Place { file, line }, raw))
}

/// All lines as they are, except those that [`check`] reports as not judged.
pub(crate) fn lines<'a>(files: &'a [&'a [u8]]) -> impl Iterator<Item = (Place, &'a [u8])> + 'a {
    files
        .iter()
        .enumerate()
        .filter(|(_, text)| !text::is_utf16(text))
        .flat_map(|(file, text)| numbered(file, text))
        .filter(|(_, raw)| !raw.contains(&0))
}

/// The lines that have content, without comments.
pub(crate) fn contents<'a>(
    files: &'a [&'a [u8]],
    program: Program,
) -> impl Iterator<Item = (Place, &'a [u8])> + 'a {
    lines(files)
        .map(move |(place, raw)| (place, Syntax::of(program, place.file).content(raw)))
        .filter(|(_, line)| !line.is_empty())
}

/// Reports everything about characters, and private keys.
pub(crate) fn check(files: &[&[u8]], program: Program, report: &mut dyn Report) {
    let mut nul = Tally::NONE;
    let mut carriage_return = Tally::NONE;
    let mut misleading = Tally::NONE;
    let mut private_key = Tally::NONE;
    for (file, text) in files.iter().enumerate() {
        let start = Some(Place { file, line: 1 });
        if text::is_utf16(text) {
            report.add(Finding::new(Severity::High, FindingKind::Utf16).at(start));
            continue;
        }
        if text.starts_with(UTF8_MARK) {
            report.add(Finding::new(Severity::Medium, FindingKind::ByteOrderMark).at(start));
        }
        let mut is_empty = true;
        for (place, raw) in numbered(file, text) {
            if raw.contains(&0) {
                nul.add_line(place);
                is_empty = false;
                continue;
            }
            if raw.ends_with(b"\r") {
                carriage_return.add_line(place);
            }
            if text::is_misleading(raw) {
                misleading.add_line(place);
            }
            // Also in comments.
            let has = |text: &[u8]| raw.windows(text.len()).any(|part| part == text);
            if has(b"PRIVATE KEY") && has(b"-----BEGIN") {
                private_key.add_line(place);
            }
            is_empty &= Syntax::of(program, file).content(raw).is_empty();
        }
        if is_empty {
            report.add(Finding::new(Severity::Low, FindingKind::NoSettings).at(start));
        }
    }
    nul.report(Severity::High, FindingKind::NulByte, report);
    misleading.report(Severity::Medium, FindingKind::MisleadingCharacter, report);
    carriage_return.report(Severity::Low, FindingKind::CarriageReturn, report);
    private_key.report(Severity::Medium, FindingKind::SecretInText, report);
}

/// Reports a path at which other users can put a file of their own.
pub(crate) fn check_path(
    path: &[u8],
    place: Place,
    option: &'static str,
    severity: Severity,
    report: &mut dyn Report,
) {
    if text::is_shared_path(path) {
        report.add(
            Finding::new(severity, FindingKind::FileReplaceable)
                .at(Some(place))
                .option(option),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn comments() {
        for (syntax, line, content) in [
            (Syntax::Chrony, " \t! a", ""),
            (Syntax::Chrony, ";a", ""),
            (Syntax::Chrony, "%a", ""),
            (Syntax::Chrony, " a # b ", "a # b"),
            (Syntax::Ntp, " a # b ", "a"),
            (Syntax::Ntp, "# b ", ""),
            (Syntax::Ntp, "; b", "; b"),
            (Syntax::Systemd, " ;a", ""),
            (Syntax::Systemd, "a ;b", "a ;b"),
            (Syntax::Systemd, "!a", "!a"),
            (Syntax::Arguments, "#a\r", "#a"),
        ] {
            assert_eq!(syntax.content(line.as_bytes()), content.as_bytes(), "{line}");
        }
    }

    #[test]
    fn lines_keep_their_place() {
        let files: [&[u8]; 3] = [
            b"\xEF\xBB\xBFa\n\n# b\n c \r\n",
            b"\xFF\xFEa\0",
            b"dd\0\ne",
        ];
        let found: Vec<_> = contents(&files, Program::Chrony)
            .map(|(place, line)| (place.file, place.line, line))
            .collect();
        let expected: [(usize, u32, &[u8]); 3] = [(0, 1, b"a"), (0, 4, b"c"), (2, 2, b"e")];
        assert_eq!(found, expected);
    }
}
