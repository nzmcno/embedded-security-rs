//! Goes through the texts line by line.

use crate::entry;
use crate::finding::{Finding, FindingKind, Findings, LineFindings, Place, Report, Severity, Tally};
use crate::input::{Account, Context, CronProgram, File, FileKind};
use crate::judge::{self, BUFFER};
use crate::setting::{self, Settings};
use crate::{access, secret};

/// Longest line that is judged.
const MAX_LINE: usize = 1024;
/// Most lines of a text that are judged.
const MAX_LINES: u32 = 20_000;

/// Judges the texts of crontabs, `cron.allow` and `cron.deny`.
///
/// Give all files of a device together, so that the lists of accounts are compared.
/// `N` is the most findings that are kept; the others are counted.
///
/// ```
/// use embedded_sec_crontab_audit::{audit_crontabs, CronProgram, File, FileKind, FindingKind};
///
/// let text = b"PATH=/usr/bin:/bin\n*/5 * * * * root /tmp/check.sh\n";
/// let files = [File::new(FileKind::System, "crontab", text)];
/// let findings = audit_crontabs::<16>(&files, CronProgram::Debian);
/// assert_eq!(findings.contains(FindingKind::ProgramWritable), Some(true));
/// ```
#[must_use]
pub fn audit_crontabs<const N: usize>(files: &[File<'_>], program: CronProgram) -> Findings<N> {
    let mut findings = Findings::new();
    if files.is_empty() {
        findings.add(Finding::new(Severity::High, FindingKind::NothingSupplied));
    }
    let mut every_minute = Tally::NONE;
    for (index, file) in files.iter().enumerate() {
        if !matches!(file.kind, FileKind::Allow | FileKind::Deny) {
            crontab(index, file, program, &mut every_minute, &mut findings);
        }
    }
    if every_minute.count() > 1 {
        every_minute.report(Severity::Info, FindingKind::EveryMinute, &mut findings);
    }
    access::judge(files, &mut findings);
    findings
}

/// Whether the program reads a file with this name in `/etc/cron.d`.
fn reads_name(name: &[u8], program: CronProgram) -> bool {
    let is_plain = !name.is_empty()
        && name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
    match program {
        CronProgram::Debian => is_plain,
        CronProgram::Cronie => {
            !name.is_empty()
                && !name.starts_with(b".")
                && !name.starts_with(b"#")
                && ![&b"~"[..], b".rpmsave", b".rpmorig", b".rpmnew"]
                    .iter()
                    .any(|end| name.ends_with(end))
        }
        _ => true,
    }
}

/// Whether a name looks like that of a file that should not be in use.
fn is_backup(name: &[u8]) -> bool {
    const ENDS: [&[u8]; 14] = [
        b".bak",
        b".disabled",
        b".dpkg-dist",
        b".dpkg-new",
        b".dpkg-old",
        b".dpkg-tmp",
        b".off",
        b".old",
        b".orig",
        b".rpmnew",
        b".rpmorig",
        b".rpmsave",
        b".save",
        b"~",
    ];
    ENDS.iter().any(|end| name.ends_with(end))
}

/// Whether the text is UTF-16, from a byte order mark or from NUL bytes in every
/// second place at the start.
fn is_utf16(text: &[u8]) -> bool {
    if text.starts_with(&[0xFF, 0xFE]) || text.starts_with(&[0xFE, 0xFF]) {
        return true;
    }
    let start = text.get(..text.len().min(64)).unwrap_or_default();
    let is_half = |skip: usize| start.len() >= 4 && start.iter().skip(skip).step_by(2).all(|&byte| byte == 0);
    // Not a text that is only NUL bytes.
    is_half(0) != is_half(1)
}

/// Control characters, and invisible characters and marks for the direction in UTF-8.
fn is_misleading(line: &[u8]) -> bool {
    line.iter()
        .any(|&byte| byte.is_ascii_control() && !matches!(byte, 0 | b'\t' | b'\r'))
        || line.windows(2).any(|pair| pair == [0xC2, 0xA0])
        || line.windows(3).any(|part| {
            matches!(
                part,
                [0xE2, 0x80, 0x8B..=0x8F | 0xAA..=0xAE] | [0xE2, 0x81, 0xA0..=0xAF] | [0xEF, 0xBB, 0xBF]
            )
        })
}

/// Lines of a text.
struct Lines<'t> {
    rest: &'t [u8],
    /// Of the last line that was taken.
    number: u32,
}

struct Line<'t> {
    text: &'t [u8],
    has_end: bool,
}

impl<'t> Lines<'t> {
    fn take(&mut self) -> Option<Line<'t>> {
        let rest = self.rest;
        if rest.is_empty() {
            return None;
        }
        self.number = self.number.saturating_add(1);
        let end = rest.iter().position(|&byte| byte == b'\n');
        let text = rest.get(..end.unwrap_or(rest.len())).unwrap_or_default();
        self.rest = end.and_then(|end| rest.get(end + 1..)).unwrap_or_default();
        Some(Line {
            text,
            has_end: end.is_some(),
        })
    }
}

/// Copies a text behind the first `length` bytes of the buffer. `None` if the line
/// gets too long.
fn append(buffer: &mut [u8], length: usize, text: &[u8]) -> Option<usize> {
    let end = length.checked_add(text.len()).filter(|end| *end <= MAX_LINE)?;
    buffer.get_mut(length..end)?.copy_from_slice(text);
    Some(end)
}

/// Moves the command to the start of the buffer. Returns its length, and whether
/// there is a `%` without a backslash. If `cuts`, the command ends there, and `\%`
/// becomes `%`.
fn move_command(buffer: &mut [u8], start: usize, end: usize, cuts: bool) -> (usize, bool) {
    let mut length = 0;
    let mut has_percent = false;
    let mut is_escaped = false;
    for from in start..end {
        let byte = buffer.get(from).copied().unwrap_or_default();
        if byte == b'%' {
            if !is_escaped {
                has_percent = true;
                if cuts {
                    break;
                }
            } else if cuts {
                // Takes the place of the backslash.
                length -= 1;
            }
        }
        is_escaped = byte == b'\\' && !is_escaped;
        if let Some(slot) = buffer.get_mut(length) {
            *slot = byte;
        }
        length += 1;
    }
    (length, has_percent)
}

/// Findings that are reported once for a file.
struct Tallies {
    carriage_return: Tally,
    misleading: Tally,
    unknown: Tally,
    errors_off: Tally,
    touches: Tally,
    root: Tally,
}

/// Judges one crontab.
fn crontab(
    index: usize,
    file: &File<'_>,
    program: CronProgram,
    every_minute: &mut Tally,
    report: &mut dyn Report,
) {
    let start = Place {
        file: index,
        line: 1,
    };
    let mut add = |severity, kind| report.add(Finding::new(severity, kind).at(start));
    let is_read = match file.kind {
        FileKind::System => !matches!(program, CronProgram::BusyBox | CronProgram::Dcron),
        FileKind::Directory => program != CronProgram::BusyBox,
        _ => true,
    };
    if !is_read {
        add(Severity::Medium, FindingKind::FileNotRead);
        return;
    }
    if file.kind == FileKind::Directory {
        let name = file.file_name();
        if !reads_name(name, program) {
            add(Severity::Medium, FindingKind::FileSkipped);
            return;
        }
        if is_backup(name) {
            add(Severity::Medium, FindingKind::FileBackup);
        } else if program == CronProgram::Unknown
            && !(reads_name(name, CronProgram::Debian) && reads_name(name, CronProgram::Cronie))
        {
            add(Severity::Low, FindingKind::FileSkipped);
        }
    }
    if is_utf16(file.text) {
        add(Severity::High, FindingKind::Utf16);
        return;
    }
    let mut text = file.text;
    if let Some(rest) = text.strip_prefix(b"\xEF\xBB\xBF") {
        add(Severity::Medium, FindingKind::ByteOrderMark);
        text = rest;
    }

    let context = Context {
        program,
        kind: file.kind,
        account: if file.kind == FileKind::User {
            Account::of(file.file_name())
        } else {
            Account::ROOT
        },
    };
    let mut tallies = Tallies {
        carriage_return: Tally::NONE,
        misleading: Tally::NONE,
        unknown: Tally::NONE,
        errors_off: Tally::NONE,
        touches: Tally::NONE,
        root: Tally::NONE,
    };
    let joins = program == CronProgram::BusyBox || file.kind == FileKind::Anacrontab;
    let mut buffer = [0u8; BUFFER];
    let mut settings = Settings::DEFAULT;
    let mut is_empty = true;
    let mut lines = Lines {
        rest: text,
        number: 0,
    };
    while let Some(line) = lines.take() {
        let place = Place {
            file: index,
            line: lines.number,
        };
        if lines.number > MAX_LINES {
            report.add(Finding::new(Severity::High, FindingKind::LimitReached).at(place));
            break;
        }
        if is_misleading(line.text) {
            tallies.misleading.add(place);
        }
        let first = line.text.trim_ascii_start();
        if first.is_empty() || first.starts_with(b"#") {
            continue;
        }
        is_empty = false;

        // Joins lines, which are then judged as one.
        let mut length = append(&mut buffer, 0, line.text);
        let mut has_end = line.has_end;
        while let Some(end) = length.filter(|_| joins) {
            if end == 0 || buffer.get(end - 1) != Some(&b'\\') || lines.number >= MAX_LINES {
                break;
            }
            let Some(next) = lines.take() else { break };
            if is_misleading(next.text) {
                tallies.misleading.add(place);
            }
            length = append(&mut buffer, end - 1, next.text);
            has_end = next.has_end;
        }

        let mut found = LineFindings::new();
        if !has_end {
            let severity = match (file.kind, program) {
                (FileKind::Anacrontab, _) => Some(Severity::Low),
                (_, CronProgram::BusyBox) => None,
                _ => Some(context.unreadable()),
            };
            if let Some(severity) = severity {
                found.add(severity, FindingKind::NoNewline);
            }
        }
        match length {
            Some(mut length) => {
                if length > 0 && buffer.get(length - 1) == Some(&b'\r') {
                    tallies.carriage_return.add(place);
                    length -= 1;
                }
                judge_line(
                    &mut buffer,
                    length,
                    &context,
                    &mut settings,
                    &mut found,
                    &mut tallies,
                    every_minute,
                    place,
                );
            }
            None => found.add(Severity::High, FindingKind::LineLong),
        }
        found.report(place, report);
    }

    if is_empty {
        report.add(Finding::new(Severity::Info, FindingKind::NoEntries).at(start));
    }
    for (tally, severity, kind) in [
        (
            tallies.carriage_return,
            Severity::Medium,
            FindingKind::CarriageReturn,
        ),
        (
            tallies.misleading,
            Severity::Medium,
            FindingKind::MisleadingCharacter,
        ),
        (tallies.unknown, Severity::Info, FindingKind::NotJudged),
        (tallies.errors_off, Severity::Info, FindingKind::OutputOff),
        (
            tallies.touches,
            Severity::Info,
            FindingKind::ArgumentWritable,
        ),
        (tallies.root, Severity::Info, FindingKind::RunsAsRoot),
    ] {
        tally.report(severity, kind, report);
    }
}

/// Judges a line that is neither empty nor a comment. It is at the start of the buffer.
#[allow(clippy::too_many_arguments)]
fn judge_line(
    buffer: &mut [u8; BUFFER],
    length: usize,
    context: &Context,
    settings: &mut Settings,
    found: &mut LineFindings,
    tallies: &mut Tallies,
    every_minute: &mut Tally,
    place: Place,
) {
    let line = buffer.get(..length).unwrap_or_default();
    if line.contains(&0) {
        found.add(Severity::High, FindingKind::NulByte);
    }
    if let Some(setting) = setting::split(line) {
        setting::judge(&setting, context, settings, found);
        return;
    }
    let Some(entry) = entry::parse(line, context, found) else {
        return;
    };
    if line.get(entry.command..).is_some_and(secret::in_text) {
        found.add(Severity::Medium, FindingKind::Secret);
    }
    if entry.every_minute {
        every_minute.add(place);
    }
    if context.has_accounts() && entry.account.is_root() {
        tallies.root.add(place);
    }

    let is_vixie = context.kind != FileKind::Anacrontab;
    // For an unknown program the whole text is judged.
    let cuts = is_vixie && matches!(context.program, CronProgram::Debian | CronProgram::Cronie);
    let (length, has_percent) = move_command(buffer, entry.command, length, cuts);
    if has_percent && (cuts || (is_vixie && context.program == CronProgram::Unknown)) {
        found.add(Severity::Medium, FindingKind::Percent);
    }
    let outcome = judge::judge(
        buffer,
        length,
        has_percent && cuts,
        entry.account,
        *settings,
        found,
    );
    if outcome.unknown {
        tallies.unknown.add(place);
    }
    if outcome.errors_off {
        tallies.errors_off.add(place);
    }
    if outcome.touches {
        tallies.touches.add(place);
    }
    let is_open = found.has(FindingKind::ProgramWritable) || found.has(FindingKind::ScriptWritable);
    if entry.at_start && is_open {
        found.add(Severity::Low, FindingKind::RebootPlace);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;

    #[test]
    fn names_in_cron_d() {
        for (name, debian, cronie) in [
            ("a-b_1", true, true),
            ("a.b", false, true),
            ("a.dpkg-old", false, true),
            ("a~", false, false),
            (".a", false, false),
            ("#a#", false, false),
            ("a.rpmsave", false, false),
            ("", false, false),
        ] {
            let name = name.as_bytes();
            assert_eq!(reads_name(name, CronProgram::Debian), debian);
            assert_eq!(reads_name(name, CronProgram::Cronie), cronie);
            assert!(reads_name(name, CronProgram::Dcron));
        }
        assert!(is_backup(b"a.bak") && is_backup(b"a~") && !is_backup(b"backup"));
    }

    #[test]
    fn encodings() {
        assert!(is_utf16(b"\xFF\xFEa") && is_utf16(b"a\0b\0") && is_utf16(b"\0a\0b\0"));
        assert!(!is_utf16(b"") && !is_utf16(b"a\0b") && !is_utf16(b"\0\0\0\0"));
        assert!(is_misleading(b"a\x1bb") && is_misleading("a\u{202E}".as_bytes()));
        assert!(is_misleading("a\u{A0}b".as_bytes()) && is_misleading("\u{2066}".as_bytes()));
        assert!(!is_misleading("a\tb\r\0 \u{E9}\u{20AC}".as_bytes()));
    }

    #[test]
    fn percent() {
        let moved = |text: &str, cuts: bool| {
            let mut buffer = text.as_bytes().to_vec();
            let (length, has_percent) = move_command(&mut buffer, 2, text.len(), cuts);
            buffer.truncate(length);
            (String::from_utf8(buffer).unwrap(), has_percent)
        };
        for (text, cuts, expected, has_percent) in [
            ("x a%b", true, "a", true),
            ("x a%b", false, "a%b", true),
            ("x a\\%b%c", true, "a%b", true),
            ("x a\\%b", true, "a%b", false),
            ("x a\\%b", false, "a\\%b", false),
            ("x a\\\\%b", true, "a\\\\", true),
            ("x ", true, "", false),
        ] {
            let result = moved(text, cuts);
            assert_eq!(result, (String::from(expected), has_percent), "{text}");
        }
    }

    #[test]
    fn lines() {
        let mut lines = Lines {
            rest: b"a\n\nb",
            number: 0,
        };
        for (text, has_end, number) in [("a", true, 1), ("", true, 2), ("b", false, 3)] {
            let line = lines.take().unwrap();
            assert_eq!(line.text, text.as_bytes());
            assert_eq!((line.has_end, lines.number), (has_end, number));
        }
        assert!(lines.take().is_none());
        let mut buffer = [0u8; BUFFER];
        assert_eq!(append(&mut buffer, 0, &[1; MAX_LINE]), Some(MAX_LINE));
        assert_eq!(append(&mut buffer, 1, &[1; MAX_LINE]), None);
    }
}
