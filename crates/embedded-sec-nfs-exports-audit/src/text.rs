//! What is searched in a whole file, whatever its format is.

use crate::finding::{Finding, FindingKind, Place, Report, Severity};

/// Longer files are not evaluated.
pub(crate) const MAX_FILE: usize = 1 << 20;
/// Longer lines are evaluated and reported.
const MAX_LINE: usize = 4096;
const BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";

/// The text without a byte order mark, or `None` if it cannot be evaluated. `check`
/// reports the reason.
pub(crate) fn usable(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() > MAX_FILE || is_other_encoding(bytes) {
        return None;
    }
    Some(bytes.strip_prefix(BYTE_ORDER_MARK).unwrap_or(bytes))
}

fn is_other_encoding(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\xFF\xFE") || bytes.starts_with(b"\xFE\xFF") || bytes.contains(&0)
}

/// Blanks as the readers of this crate understand them. A carriage return counts as
/// one, and is reported by `check`.
pub(crate) const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r')
}

/// The number of a line, from the number of lines before it.
pub(crate) fn line_number(before: usize) -> u32 {
    u32::try_from(before).unwrap_or(u32::MAX).saturating_add(1)
}

/// The first place of something, and how often it occurs.
#[derive(Clone, Copy, Default)]
pub(crate) struct Occurrences {
    first: Option<Place>,
    count: u32,
}

impl Occurrences {
    pub(crate) fn note(&mut self, place: Place) {
        self.first = self.first.or(Some(place));
        self.count = self.count.saturating_add(1);
    }

    /// Reports one finding for all of them, if there are any.
    pub(crate) fn report(self, severity: Severity, kind: FindingKind, report: &mut Report<'_>) {
        if let Some(place) = self.first {
            report(Finding::new(severity, kind).at(place).counted(self.count));
        }
    }
}

/// Reports what is wrong with a file as a whole and with its characters.
pub(crate) fn check(file: usize, bytes: &[u8], report: &mut Report<'_>) {
    let whole = Place::new(file, 0);
    if bytes.len() > MAX_FILE {
        report(Finding::new(Severity::High, FindingKind::FileTooLong).at(whole));
        return;
    }
    if is_other_encoding(bytes) {
        report(Finding::new(Severity::High, FindingKind::Encoding).at(whole));
        return;
    }
    if bytes.starts_with(BYTE_ORDER_MARK) {
        report(Finding::new(Severity::Medium, FindingKind::ByteOrderMark).at(Place::new(file, 1)));
    }
    let mut returns = Occurrences::default();
    let mut misleading = Occurrences::default();
    let mut invalid = Occurrences::default();
    let mut long = Occurrences::default();
    let text = bytes.strip_prefix(BYTE_ORDER_MARK).unwrap_or(bytes);
    for (index, line) in text.split(|byte| *byte == b'\n').enumerate() {
        let place = Place::new(file, line_number(index));
        let line = match line.strip_suffix(b"\r") {
            Some(line) => {
                returns.note(place);
                line
            }
            None => line,
        };
        if line.len() > MAX_LINE {
            long.note(place);
        }
        match core::str::from_utf8(line) {
            Ok(line) if line.chars().any(is_misleading) => misleading.note(place),
            Ok(_) => {}
            Err(_) => {
                invalid.note(place);
                if line.iter().any(|byte| is_misleading(char::from(*byte))) {
                    misleading.note(place);
                }
            }
        }
    }
    returns.report(Severity::Medium, FindingKind::CarriageReturn, report);
    misleading.report(Severity::Medium, FindingKind::MisleadingCharacter, report);
    invalid.report(Severity::Low, FindingKind::NotUtf8, report);
    long.report(Severity::Medium, FindingKind::LineTooLong, report);
}

/// Control characters, invisible ones, and those that change the direction of the text.
fn is_misleading(character: char) -> bool {
    (character.is_control() && character != '\t')
        || matches!(
            character,
            '\u{a0}'
                | '\u{ad}'
                | '\u{61c}'
                | '\u{2000}'..='\u{200f}'
                | '\u{2028}'..='\u{202f}'
                | '\u{205f}'..='\u{2069}'
                | '\u{3000}'
                | '\u{feff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::{String, ToString};
    use std::vec;
    use std::vec::Vec;

    fn found(bytes: &[u8]) -> String {
        let mut findings = Vec::new();
        check(0, bytes, &mut |finding| findings.push(finding));
        findings
            .iter()
            .map(|finding| {
                std::format!(
                    "{} {} x{}",
                    finding.kind.code(),
                    finding.place.map_or(String::new(), |place| place.to_string()),
                    finding.count
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    #[test]
    fn whole_files() {
        assert_eq!(found(b""), "");
        assert_eq!(found(b"/srv host(ro)\n"), "");
        assert_eq!(found(b"\xFF\xFE/"), "NFS-ENCODING file 0 x1");
        assert_eq!(found(b"\xFE\xFF"), "NFS-ENCODING file 0 x1");
        assert_eq!(found(b"/srv\0"), "NFS-ENCODING file 0 x1");
        assert_eq!(found(b"\xEF\xBB\xBF/srv"), "NFS-BYTE-ORDER-MARK file 0, line 1 x1");
        assert_eq!(usable(b"\xEF\xBB\xBF/srv"), Some(&b"/srv"[..]));
        assert_eq!(usable(b"/srv\0"), None);
    }

    #[test]
    fn sizes() {
        // Many short lines, so that only the size of the file matters.
        let mut text = b"#\n".repeat(MAX_FILE / 2);
        assert_eq!(found(&text), "");
        assert!(usable(&text).is_some());
        text.push(b'#');
        assert_eq!(found(&text), "NFS-FILE-TOO-LONG file 0 x1");
        assert_eq!(usable(&text), None);

        let mut line = vec![b'a'; MAX_LINE];
        assert_eq!(found(&line), "");
        line.push(b'a');
        assert_eq!(found(&line), "NFS-LINE-TOO-LONG file 0, line 1 x1");
    }

    #[test]
    fn characters() {
        assert_eq!(found(b"a\r\nb\r\n"), "NFS-CARRIAGE-RETURN file 0, line 1 x2");
        assert_eq!(found(b"\na\rb"), "NFS-MISLEADING-CHAR file 0, line 2 x1");
        assert_eq!(found("a\u{a0}(rw)".as_bytes()), "NFS-MISLEADING-CHAR file 0, line 1 x1");
        assert_eq!(found("a\u{202e}b\n\u{200b}".as_bytes()), "NFS-MISLEADING-CHAR file 0, line 1 x2");
        assert_eq!(found("/srv/\u{fc}\t".as_bytes()), "");
        // Latin-1. In it, 0xA0 is a blank that does not look like one to a program.
        assert_eq!(found(b"/srv/\xFC"), "NFS-NOT-UTF8 file 0, line 1 x1");
        assert_eq!(
            found(b"a\xA0b"),
            "NFS-MISLEADING-CHAR file 0, line 1 x1; NFS-NOT-UTF8 file 0, line 1 x1"
        );
    }
}
