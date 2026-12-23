//! A line with a job: when, as whom, and where the command begins.

use crate::finding::{FindingKind, LineFindings, Severity};
use crate::input::{Account, Context, CronProgram, FileKind};
use crate::program::is_no_account;
use crate::schedule;

/// A job. The command is the rest of the line from `command` on.
pub(crate) struct Entry {
    pub(crate) command: usize,
    pub(crate) account: Account,
    pub(crate) at_start: bool,
    pub(crate) every_minute: bool,
}

/// Names of times behind `@` that Debian, cronie and dcron know.
const NICKNAMES: [&[u8]; 8] = [
    b"@annually",
    b"@daily",
    b"@hourly",
    b"@midnight",
    b"@monthly",
    b"@reboot",
    b"@weekly",
    b"@yearly",
];

/// Accounts that are often written in front of a command by mistake.
const COMMON_ACCOUNTS: [&[u8]; 3] = [b"nobody", b"root", b"www-data"];

const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

/// Start and end of the first word at or behind `from`.
fn word(line: &[u8], from: usize) -> Option<(usize, usize)> {
    let rest = line.get(from..)?;
    let start = from + rest.iter().position(|&byte| !is_blank(byte))?;
    let length = line
        .get(start..)?
        .iter()
        .position(|&byte| is_blank(byte))
        .unwrap_or(line.len() - start);
    Some((start, start + length))
}

/// Reads a line that is no setting and no comment. `None` if it has no command.
///
/// A command is also returned if the time cannot be read, since another cron program
/// may accept it.
pub(crate) fn parse(line: &[u8], context: &Context, found: &mut LineFindings) -> Option<Entry> {
    let mut entry = Entry {
        command: 0,
        account: context.account,
        at_start: false,
        every_minute: false,
    };
    let behind = if context.kind == FileKind::Anacrontab {
        anacron_time(line, context, found)
    } else {
        cron_time(line, context, &mut entry, found)
    };
    let first = behind.and_then(|behind| word(line, behind));
    let Some((mut start, mut end)) = first else {
        found.add(context.unreadable(), FindingKind::Syntax);
        return None;
    };
    if context.kind == FileKind::Anacrontab {
        entry.command = start;
        return Some(entry);
    }

    // A sixth field.
    while line.get(start..end).is_some_and(|text| text.starts_with(b"*")) {
        found.add(context.unreadable(), FindingKind::Syntax);
        (start, end) = word(line, end)?;
    }

    let text = line.get(start..end).unwrap_or_default();
    let after = word(line, end);
    if context.has_accounts() {
        match after {
            Some(after) if !is_no_account(text) => {
                entry.account = Account::of(text);
                (start, end) = after;
            }
            _ => {
                found.add(context.unreadable(), FindingKind::UserMissing);
                entry.account = Account::ROOT;
            }
        }
    } else if COMMON_ACCOUNTS.contains(&text) || context.account.is_named(text) {
        if let Some(after) = after {
            found.add(Severity::Medium, FindingKind::UserExtra);
            (start, end) = after;
        }
    }

    // `-n` in front of the command is an option of cronie. Others are an error.
    while line.get(start..end).is_some_and(|text| text.starts_with(b"-")) {
        if context.program != CronProgram::Cronie || line.get(start..end) != Some(b"-n") {
            found.add(context.unreadable(), FindingKind::Syntax);
        }
        (start, end) = word(line, end)?;
    }
    entry.command = start;
    Some(entry)
}

/// Reads the time. Returns the place behind it, or `None` if words are missing.
fn cron_time(
    line: &[u8],
    context: &Context,
    entry: &mut Entry,
    found: &mut LineFindings,
) -> Option<usize> {
    let (mut start, end) = word(line, 0)?;
    // cronie then writes nothing to the log. Only root may use it.
    if line.get(start) == Some(&b'-') {
        if context.program != CronProgram::Cronie || !context.account.is_root() {
            found.add(context.unreadable(), FindingKind::Syntax);
        }
        start += 1;
    }
    if line.get(start) == Some(&b'@') {
        let name = line.get(start..end).unwrap_or_default();
        let is_known = NICKNAMES.contains(&name)
            || (name == b"@noauto" && context.program == CronProgram::Dcron);
        if !is_known {
            found.add(context.unreadable(), FindingKind::Syntax);
        }
        entry.at_start = name == b"@reboot";
        return Some(end);
    }

    let mut fields: [&[u8]; 5] = [b""; 5];
    let mut at = start;
    for field in &mut fields {
        let (start, end) = word(line, at)?;
        *field = line.get(start..end)?;
        at = end;
    }
    match schedule::parse(&fields, context.program) {
        Ok(times) => {
            entry.every_minute = times.every_minute;
            if times.never {
                found.add(Severity::Medium, FindingKind::TimeNever);
            }
            if times.days {
                found.add(Severity::Low, FindingKind::TimeDays);
            }
            if times.step.is_some() {
                found.add_for(Severity::Low, FindingKind::TimeStep, times.step);
            }
        }
        Err(field) => found.add_for(context.unreadable(), FindingKind::Syntax, Some(field)),
    }
    Some(at)
}

/// Reads period, delay and name of a job of anacron.
fn anacron_time(line: &[u8], context: &Context, found: &mut LineFindings) -> Option<usize> {
    let mut words = [(0, 0); 3];
    let mut at = 0;
    for slot in &mut words {
        *slot = word(line, at)?;
        at = slot.1;
    }
    let is_number = |text: &[u8]| !text.is_empty() && text.iter().all(u8::is_ascii_digit);
    let [period, delay, _] = words.map(|(start, end)| line.get(start..end).unwrap_or_default());
    let is_period = is_number(period)
        || matches!(
            period,
            b"@annually" | b"@daily" | b"@monthly" | b"@weekly" | b"@yearly"
        );
    if !is_period || !is_number(delay) {
        found.add(context.unreadable(), FindingKind::Syntax);
    }
    Some(at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Findings, Place};
    use std::string::String;
    use std::vec::Vec;

    /// The command, the account (`#` for root, `-` for another), and the codes.
    fn read(line: &str, kind: FileKind, program: CronProgram) -> (String, Vec<&'static str>) {
        let context = Context {
            program,
            kind,
            account: Account::ROOT,
        };
        let mut found = LineFindings::new();
        let command = match parse(line.as_bytes(), &context, &mut found) {
            Some(entry) => {
                let sign = if entry.account.is_root() { "#" } else { "-" };
                String::from(sign) + &line[entry.command..]
            }
            None => String::new(),
        };
        let mut findings = Findings::<8>::new();
        found.report(Place { file: 0, line: 1 }, &mut findings);
        (command, findings.iter().map(|finding| finding.kind.code()).collect())
    }

    /// Line, result, codes.
    type Case = (&'static str, &'static str, &'static [&'static str]);

    #[test]
    fn system_lines() {
        const CASES: &[Case] = &[
            ("1 2 * * * root a b", "#a b", &[]),
            ("\t1  2 * * *\tbob  a", "-a", &[]),
            ("@daily bob a", "-a", &[]),
            ("1 2 * * * /bin/a b", "#/bin/a b", &["CTB-USER-MISSING"]),
            ("1 2 * * * root", "#root", &["CTB-USER-MISSING"]),
            ("@daily run-parts /a", "#run-parts /a", &["CTB-USER-MISSING"]),
            ("1 2 * * * * root a", "#a", &["CTB-LINE-SYNTAX"]),
            ("1 2 * * *", "", &["CTB-LINE-SYNTAX"]),
            ("1 2 * *", "", &["CTB-LINE-SYNTAX"]),
            ("@often root a", "#a", &["CTB-LINE-SYNTAX"]),
            ("-1 2 * * * root a", "#a", &["CTB-LINE-SYNTAX"]),
            ("1 2 * * * root -n a", "#a", &["CTB-LINE-SYNTAX"]),
            ("99 2 30 2 * bob a", "-a", &["CTB-LINE-SYNTAX"]),
            ("1 2 30 2 * bob a", "-a", &["CTB-TIME-NEVER"]),
        ];
        for &(line, command, codes) in CASES {
            let result = read(line, FileKind::System, CronProgram::Debian);
            assert_eq!(result, (String::from(command), codes.to_vec()), "{line}");
        }
        for line in ["-1 2 * * * root a", "1 2 * * * root -n a"] {
            let result = read(line, FileKind::System, CronProgram::Cronie);
            assert_eq!(result, (String::from("#a"), Vec::new()), "{line}");
        }
    }

    #[test]
    fn user_lines() {
        const CASES: &[Case] = &[
            ("1 2 * * * a b", "#a b", &[]),
            ("1 2 * * * root a", "#a", &["CTB-USER-EXTRA"]),
            ("1 2 * * * root", "#root", &[]),
        ];
        for &(line, command, codes) in CASES {
            let result = read(line, FileKind::User, CronProgram::BusyBox);
            assert_eq!(result, (String::from(command), codes.to_vec()), "{line}");
        }
        let result = read("@noauto root a", FileKind::Directory, CronProgram::Dcron);
        assert_eq!(result, (String::from("#a"), ["CTB-USER-EXTRA"].to_vec()));
    }

    #[test]
    fn anacron_lines() {
        const CASES: &[Case] = &[
            ("1 5 cron.daily run-parts /a", "#run-parts /a", &[]),
            ("@monthly 45 x a", "#a", &[]),
            ("x 45 x a", "#a", &["CTB-LINE-SYNTAX"]),
            ("1 5 x", "", &["CTB-LINE-SYNTAX"]),
        ];
        for &(line, command, codes) in CASES {
            let result = read(line, FileKind::Anacrontab, CronProgram::Debian);
            assert_eq!(result, (String::from(command), codes.to_vec()), "{line}");
        }
    }
}
