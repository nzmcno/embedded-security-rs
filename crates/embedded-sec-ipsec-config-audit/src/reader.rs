//! Checks of characters that all formats share, and small checks of values.

use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};
use crate::policy::Source;
use crate::text;

const UTF8_MARK: &[u8] = b"\xEF\xBB\xBF";

/// The text without a byte order mark. Empty for UTF-16, which [`check`] reports as
/// not judged.
pub(crate) fn body(text: &[u8]) -> &[u8] {
    if text::is_utf16(text) {
        &[]
    } else {
        text.strip_prefix(UTF8_MARK).unwrap_or(text)
    }
}

/// The lines of a text with their places.
pub(crate) fn lines(file: usize, text: &[u8]) -> impl Iterator<Item = (Place, &[u8])> + '_ {
    let numbers = (1..u32::MAX).chain(core::iter::repeat(u32::MAX));
    numbers
        .zip(body(text).split(|byte| *byte == b'\n'))
        .map(move |(line, raw)| (Place { file, line }, raw))
}

/// Reports everything about characters, and private keys.
pub(crate) fn check(sources: &[Source<'_>], report: &mut dyn Report) {
    let mut nul = Tally::NONE;
    let mut carriage_return = Tally::NONE;
    let mut misleading = Tally::NONE;
    let mut private_key = Tally::NONE;
    for (file, source) in sources.iter().enumerate() {
        let start = Place { file, line: 1 };
        if text::is_utf16(source.text) {
            report.add(Finding::new(Severity::High, FindingKind::Utf16).at(start));
            continue;
        }
        if source.text.starts_with(UTF8_MARK) {
            report.add(Finding::new(Severity::Medium, FindingKind::ByteOrderMark).at(start));
        }
        let mut is_empty = true;
        for (place, raw) in lines(file, source.text) {
            if raw.contains(&0) {
                nul.add_line(place);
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
            is_empty &= matches!(text::trim(raw), [] | [b'#', ..]);
        }
        if is_empty {
            report.add(Finding::new(Severity::Low, FindingKind::NoSettings).at(start));
        }
    }
    nul.report(Severity::High, FindingKind::NulByte, report);
    misleading.report(Severity::Medium, FindingKind::MisleadingCharacter, report);
    carriage_return.report(Severity::Low, FindingKind::CarriageReturn, report);
    private_key.report(Severity::Medium, FindingKind::PrivateKeyInText, report);
}

/// Reports files at which other users can put one of their own. The value may be a
/// list, or a program with arguments.
pub(crate) fn check_paths(
    value: &[u8],
    place: Place,
    option: &'static str,
    severity: Severity,
    report: &mut dyn Report,
) {
    if text::list(value).any(text::is_shared_path) {
        report.add(
            Finding::new(severity, FindingKind::FileReplaceable)
                .at(place)
                .option(option),
        );
    }
}

/// Reports a value that is not known.
pub(crate) fn malformed(place: Place, option: &'static str, report: &mut dyn Report) {
    report.add(
        Finding::new(Severity::Medium, FindingKind::ValueMalformed)
            .at(place)
            .option(option),
    );
}

/// Reports a debug level that writes too much.
pub(crate) fn check_log_level(
    level: &[u8],
    place: Place,
    option: &'static str,
    report: &mut dyn Report,
) {
    if matches!(level, [b'-', rest @ ..] if text::decimal(rest).is_some()) {
        return;
    }
    let (severity, kind) = match text::number(level) {
        Some(0..=2) => return,
        Some(3) => (Severity::Low, FindingKind::LogRaw),
        Some(_) => (Severity::Medium, FindingKind::LogSecrets),
        None => (Severity::Medium, FindingKind::ValueMalformed),
    };
    report.add(Finding::new(severity, kind).at(place).option(option));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Findings;
    use std::vec::Vec;

    #[test]
    fn lines_keep_their_place() {
        let found: Vec<_> = lines(3, b"\xEF\xBB\xBFa\n\nb\r")
            .map(|(place, line)| (place.file, place.line, line))
            .collect();
        let expected: [(usize, u32, &[u8]); 3] = [(3, 1, b"a"), (3, 2, b""), (3, 3, b"b\r")];
        assert_eq!(found, expected);
        assert_eq!(lines(0, b"\xFF\xFEa\0").count(), 1);
    }

    #[test]
    fn log_levels() {
        let place = Place { file: 0, line: 1 };
        let kind = |level: &str| {
            let mut findings = Findings::<2>::new();
            check_log_level(level.as_bytes(), place, "ike", &mut findings);
            let kind = findings.iter().next().map(|finding| finding.kind);
            kind
        };
        for quiet in ["-1", "0", "1", "2"] {
            assert_eq!(kind(quiet), None, "{quiet}");
        }
        assert_eq!(kind("3"), Some(FindingKind::LogRaw));
        assert_eq!(kind("4"), Some(FindingKind::LogSecrets));
        assert_eq!(kind("0x4"), Some(FindingKind::LogSecrets));
        assert_eq!(kind("99"), Some(FindingKind::LogSecrets));
        assert_eq!(kind("all"), Some(FindingKind::ValueMalformed));
        assert_eq!(kind("-"), Some(FindingKind::ValueMalformed));
    }
}
