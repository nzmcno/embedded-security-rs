//! Lines of the form `NAME = value`, and what variables mean.

use crate::finding::{FindingKind, LineFindings, Severity};
use crate::input::{Account, Context, CronProgram, FileKind};
use crate::place::{basename, is_top, is_writable, Directory};
use crate::program::is_usual_shell;
use crate::secret;

/// What the settings so far mean for the commands behind them.
#[derive(Clone, Copy)]
pub(crate) struct Settings {
    /// The directory in which commands start.
    pub(crate) home: Directory,
    /// `PATH` has an empty or relative entry.
    pub(crate) relative_path: bool,
}

impl Settings {
    /// The home directory of the account is assumed to be its own.
    pub(crate) const DEFAULT: Self = Self {
        home: Directory::Safe,
        relative_path: false,
    };
}

/// A setting as cron reads it.
pub(crate) struct Setting<'t> {
    pub(crate) name: &'t [u8],
    pub(crate) value: &'t [u8],
    /// Without quotes, and without blanks around `=` and in the value.
    is_plain: bool,
}

fn trim(text: &[u8]) -> &[u8] {
    text.trim_ascii()
}

/// Divides a setting. `None` if the line is something else.
pub(crate) fn split(line: &[u8]) -> Option<Setting<'_>> {
    let line = trim(line);
    let first = *line.first()?;
    let is_quote = |byte: u8| matches!(byte, b'"' | b'\'');
    let (name, rest) = if is_quote(first) {
        let inner = line.get(1..)?;
        let end = inner.iter().position(|&byte| byte == first)?;
        (inner.get(..end)?, inner.get(end + 1..)?)
    } else {
        let end = line
            .iter()
            .position(|&byte| byte == b'=' || byte.is_ascii_whitespace())?;
        line.split_at_checked(end)?
    };
    if name.is_empty() || name.contains(&b'=') {
        return None;
    }
    let behind = trim(rest).strip_prefix(b"=")?;
    let value = trim(behind);
    let quote = value.first().copied().filter(|&byte| is_quote(byte));
    let is_plain = !is_quote(first)
        && quote.is_none()
        && rest.starts_with(b"=")
        && behind.len() == value.len()
        && !value.iter().any(u8::is_ascii_whitespace);
    let value = match quote {
        Some(quote) => {
            let inner = value.get(1..)?;
            let end = inner.iter().position(|&byte| byte == quote)?;
            if !trim(inner.get(end + 1..)?).is_empty() {
                return None;
            }
            inner.get(..end)?
        }
        None => value,
    };
    Some(Setting {
        name,
        value,
        is_plain,
    })
}

/// What the entries of `PATH` are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct PathMarks {
    pub(crate) writable: bool,
    pub(crate) relative: bool,
    /// An entry with a variable or `~`.
    pub(crate) variable: bool,
}

pub(crate) fn path_marks(value: &[u8], account: &Account) -> PathMarks {
    let mut marks = PathMarks::default();
    for entry in value.split(|&byte| byte == b':') {
        let is_variable = entry.starts_with(b"~") || entry.contains(&b'$');
        marks.variable |= is_variable;
        if entry.starts_with(b"/") {
            marks.writable |= is_writable(entry, account);
        } else {
            marks.relative |= !is_variable;
        }
    }
    marks
}

/// Variables with files or directories from which programs read code or settings.
const CODE: [&str; 16] = [
    "BASH_ENV",
    "ENV",
    "GCONV_PATH",
    "GIT_CONFIG_GLOBAL",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "LUA_PATH",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PERL5LIB",
    "PERL5OPT",
    "PYTHONHOME",
    "PYTHONPATH",
    "RUBYLIB",
    "RUBYOPT",
];

/// Judges a variable that is not `PATH`, wherever it is set.
pub(crate) fn judge_variable(
    name: &[u8],
    value: &[u8],
    account: &Account,
    found: &mut LineFindings,
) {
    if let Some(known) = CODE.iter().find(|known| known.as_bytes() == name) {
        let is_open = value
            .split(|byte| b": ;=".contains(byte))
            .any(|entry| entry.starts_with(b"/") && is_writable(entry, account));
        if is_open {
            found.add_for(account.grave(), FindingKind::VariableWritable, Some(*known));
        }
    }
    let checks_nothing = match name {
        b"GIT_SSL_NO_VERIFY" => !matches!(value, b"" | b"0" | b"false"),
        b"NODE_TLS_REJECT_UNAUTHORIZED" | b"PYTHONHTTPSVERIFY" => value == b"0",
        _ => false,
    };
    if checks_nothing {
        found.add(account.medium(), FindingKind::CheckOff);
    }
}

/// The directory that a value of `HOME` names.
pub(crate) fn home(value: &[u8], account: &Account) -> Directory {
    if !value.starts_with(b"/") || value.contains(&b'$') {
        Directory::Unknown
    } else if is_writable(value, account) {
        Directory::Writable
    } else if is_top(value) {
        Directory::Top
    } else {
        Directory::Safe
    }
}

/// Judges a setting and changes what holds for the commands behind it.
pub(crate) fn judge(
    setting: &Setting<'_>,
    context: &Context,
    settings: &mut Settings,
    found: &mut LineFindings,
) {
    let Setting { name, value, .. } = *setting;
    let account = &context.account;
    let is_anacron = context.kind == FileKind::Anacrontab;
    if secret::in_setting(name, value) {
        found.add(Severity::Medium, FindingKind::Secret);
    }

    // Programs with few settings.
    let is_read = is_anacron
        || match context.program {
            CronProgram::BusyBox => {
                setting.is_plain && matches!(name, b"MAILTO" | b"PATH" | b"SHELL")
            }
            CronProgram::Dcron => false,
            _ => true,
        };
    if !is_read {
        found.add(Severity::Low, FindingKind::VariableNoEffect);
        return;
    }

    let mut has_effect = true;
    match name {
        b"PATH" => {
            let marks = path_marks(value, account);
            if marks.writable {
                found.add(account.grave(), FindingKind::PathOpen);
            }
            if marks.relative {
                found.add(account.medium(), FindingKind::PathRelative);
            }
            if marks.variable {
                found.add(Severity::Medium, FindingKind::PathVariable);
            }
            settings.relative_path = marks.relative;
        }
        b"SHELL" => judge_shell(value, account, found),
        b"HOME" => {
            settings.home = home(value, account);
            if settings.home == Directory::Writable {
                found.add_for(account.grave(), FindingKind::VariableWritable, Some("HOME"));
            }
        }
        b"MAILTO" => judge_mail(value, context.program, found),
        b"LOGNAME" | b"USER" => has_effect = false,
        b"CRON_TZ" | b"RANDOM_DELAY" => {
            has_effect = is_anacron || context.program == CronProgram::Cronie;
        }
        _ if is_misspelled(name) => found.add(Severity::Low, FindingKind::VariableName),
        _ => judge_variable(name, value, account, found),
    }
    if !has_effect {
        found.add(Severity::Low, FindingKind::VariableNoEffect);
    }
    let is_replaced =
        context.program == CronProgram::Cronie && matches!(name, b"MAILFROM" | b"MAILTO");
    if name != b"PATH" && !is_replaced && (value.contains(&b'$') || value.starts_with(b"~")) {
        found.add(Severity::Low, FindingKind::VariableNotReplaced);
    }
}

fn judge_shell(value: &[u8], account: &Account, found: &mut LineFindings) {
    if value.starts_with(b"/") && is_writable(value, account) {
        found.add_for(account.grave(), FindingKind::ProgramWritable, Some("SHELL"));
        return;
    }
    let name = basename(value);
    let directory = value.strip_suffix(name).unwrap_or_default();
    let is_usual = matches!(
        directory,
        b"/bin/" | b"/usr/bin/" | b"/usr/local/bin/" | b"/opt/bin/"
    );
    if !is_usual || !is_usual_shell(name) {
        found.add(Severity::Medium, FindingKind::Shell);
    }
}

fn judge_mail(value: &[u8], program: CronProgram, found: &mut LineFindings) {
    if value.is_empty() {
        found.add(Severity::Info, FindingKind::MailOff);
        return;
    }
    if value.contains(&b'$') {
        // Replaced by cronie. For the others there is a finding about it.
        if program != CronProgram::Cronie {
            found.add(Severity::Low, FindingKind::MailValue);
        }
        return;
    }
    let is_usable = value.first().is_some_and(u8::is_ascii_alphanumeric)
        && value
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"@!:%-.,_+".contains(byte));
    if !is_usable {
        found.add(Severity::Low, FindingKind::MailValue);
    }
    let is_outside = value.split(|&byte| byte == b',').any(|address| {
        let mut parts = trim(address).rsplitn(2, |&byte| byte == b'@');
        let host = parts.next().unwrap_or_default();
        parts.next().is_some()
            && !host.eq_ignore_ascii_case(b"localhost")
            && !host.eq_ignore_ascii_case(b"localhost.localdomain")
    });
    if is_outside {
        found.add(Severity::Low, FindingKind::MailOutside);
    }
}

/// Settings of cron whose names are often written in a wrong way.
const SPELLED: [&str; 7] = [
    "CRON_TZ",
    "HOME",
    "MAILFROM",
    "MAILTO",
    "PATH",
    "RANDOM_DELAY",
    "SHELL",
];

/// Whether an unknown name is almost that of a setting of cron: other letter case,
/// `_` or `-`, or one letter wrong in a longer name.
fn is_misspelled(name: &[u8]) -> bool {
    let plain = |text: &'static [u8], other: &[u8]| {
        let letters = |byte: &&u8| !matches!(byte, b'_' | b'-');
        let mut left = text.iter().filter(letters);
        let mut right = other.iter().filter(letters);
        loop {
            match (left.next(), right.next()) {
                (None, None) => return true,
                (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => {}
                _ => return false,
            }
        }
    };
    SPELLED.iter().any(|known| {
        let known = known.as_bytes();
        known != name && (plain(known, name) || (known.len() >= 5 && is_one_edit(known, name)))
    })
}

/// One letter is missing, added, wrong, or two neighbours are exchanged.
fn is_one_edit(left: &[u8], right: &[u8]) -> bool {
    let equal = |pair: &(&u8, &u8)| pair.0 == pair.1;
    let shorter = left.len().min(right.len());
    let start = left.iter().zip(right).take_while(equal).count();
    let end = left
        .iter()
        .rev()
        .zip(right.iter().rev())
        .take_while(equal)
        .count()
        .min(shorter - start);
    let rest = (left.len() - start - end, right.len() - start - end);
    match rest {
        (0 | 1, 1) | (1, 0) => true,
        (2, 2) => {
            left.get(start) == right.get(start + 1) && left.get(start + 1) == right.get(start)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(line: &str) -> Option<(&[u8], &[u8], bool)> {
        split(line.as_bytes()).map(|setting| (setting.name, setting.value, setting.is_plain))
    }

    #[test]
    fn settings() {
        for (line, name, value, is_plain) in [
            ("A=b", "A", "b", true),
            ("A=", "A", "", true),
            ("  A=b \t", "A", "b", true),
            ("A = b c ", "A", "b c", false),
            ("A=b c", "A", "b c", false),
            ("\"A\"='b '", "A", "b ", false),
            ("A=\"\"", "A", "", false),
            ("A=b # c", "A", "b # c", false),
            ("A=b\"c", "A", "b\"c", true),
        ] {
            let expected = Some((name.as_bytes(), value.as_bytes(), is_plain));
            assert_eq!(parts(line), expected, "{line}");
        }
        for line in ["", "A", "=b", "A b=c", "* * * * * A=b", "A=\"b", "A='b' c", "\"A=\"=b", "'A"] {
            assert!(parts(line).is_none(), "{line}");
        }
    }

    #[test]
    fn paths() {
        let marks = |value: &str| {
            let marks = path_marks(value.as_bytes(), &Account::ROOT);
            (marks.writable, marks.relative, marks.variable)
        };
        assert_eq!(marks("/usr/bin:/bin"), (false, false, false));
        assert_eq!(marks("/usr/bin:"), (false, true, false));
        assert_eq!(marks("/usr/bin:."), (false, true, false));
        assert_eq!(marks("/tmp:$PATH"), (true, false, true));
        assert_eq!(marks("~/bin"), (false, false, true));
        assert_eq!(marks(""), (false, true, false));
        assert!(CODE.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn homes() {
        assert_eq!(home(b"/", &Account::ROOT), Directory::Top);
        assert_eq!(home(b"/root", &Account::ROOT), Directory::Safe);
        assert_eq!(home(b"/tmp/", &Account::ROOT), Directory::Writable);
        assert_eq!(home(b"$X", &Account::ROOT), Directory::Unknown);
    }

    #[test]
    fn spelling() {
        for name in ["Path", "path", "MAIL_TO", "MAILT0", "MAILO", "MIALTO", "SHELLS", "CRONTZ"] {
            assert!(is_misspelled(name.as_bytes()), "{name}");
        }
        for name in ["", "MATH", "LANG", "HOMES", "MAILER", "TZ", "MALIOT", "MAILFROM"] {
            assert!(!is_misspelled(name.as_bytes()), "{name}");
        }
    }
}
