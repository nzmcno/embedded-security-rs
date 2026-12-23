//! `/etc/inittab` in the form of BusyBox init.

use crate::audit::{Auditor, Origin, MAX_DEPTH};
use crate::command::{is_blank, lines, trim_start};
use crate::{Finding, FindingKind, Severity, MAX_LINE_LEN};

/// The third field of an entry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    /// Documented for BusyBox init.
    BusyBox { ask_first: bool },
    /// Only in the SysV form. `starts` is false if the command is ignored.
    SysV { starts: bool },
    /// Only in procd (OpenWrt).
    Procd { ask_first: bool },
    Missing,
    Unknown,
}

impl Action {
    fn of(field: &[u8]) -> Self {
        if field.iter().all(|&byte| is_blank(byte)) {
            return Self::Missing;
        }
        let is = |name: &[u8]| field.eq_ignore_ascii_case(name);
        if is(b"initdefault") || is(b"off") {
            return Self::SysV { starts: false };
        }
        if is(b"boot")
            || is(b"bootwait")
            || is(b"ondemand")
            || is(b"powerwait")
            || is(b"powerfail")
            || is(b"powerokwait")
            || is(b"powerfailnow")
            || is(b"kbrequest")
        {
            return Self::SysV { starts: true };
        }
        if is(b"askconsole") || is(b"askconsolelate") {
            return Self::Procd { ask_first: true };
        }
        if is(b"respawnlate") {
            return Self::Procd { ask_first: false };
        }
        // The spelling counts from here on.
        if field == b"askfirst" {
            return Self::BusyBox { ask_first: true };
        }
        if field == b"sysinit"
            || field == b"wait"
            || field == b"once"
            || field == b"respawn"
            || field == b"shutdown"
            || field == b"restart"
            || field == b"ctrlaltdel"
        {
            return Self::BusyBox { ask_first: false };
        }
        Self::Unknown
    }
}

/// The fields of an entry that matter.
struct Entry<'a> {
    runlevels: &'a [u8],
    action: Action,
    process: &'a [u8],
}

impl<'a> Entry<'a> {
    /// `None` if there are fewer than four fields.
    fn parse(line: &'a [u8]) -> Option<Self> {
        let mut fields = line.splitn(4, |&byte| byte == b':').skip(1);
        Some(Self {
            runlevels: fields.next()?,
            action: Action::of(fields.next()?),
            process: fields.next()?,
        })
    }
}

fn is_comment(line: &[u8]) -> bool {
    line.starts_with(b"#")
}

/// Whether an entry has an action that only the SysV form has.
fn has_sysv_form(bytes: &[u8]) -> bool {
    lines(bytes).any(|line| {
        let text = trim_start(line.span.of(bytes));
        !is_comment(text)
            && Entry::parse(text).is_some_and(|entry| matches!(entry.action, Action::SysV { .. }))
    })
}

/// Which findings have been reported and are not repeated.
#[derive(Default)]
struct Reported {
    carriage_return: bool,
    sysv: bool,
    procd: bool,
    runlevels: bool,
}

impl<F: FnMut(Finding)> Auditor<F> {
    pub(crate) fn check_inittab(&mut self, bytes: &[u8]) {
        let sysv = has_sysv_form(bytes);
        let mut reported = Reported::default();
        let mut has_entries = false;
        for line in lines(bytes) {
            self.line = Some(line.number);
            if line.carriage_return && !reported.carriage_return {
                reported.carriage_return = true;
                self.report(Severity::Medium, FindingKind::CarriageReturn);
            }
            let text = trim_start(line.span.of(bytes));
            if text.is_empty() || is_comment(text) {
                continue;
            }
            has_entries = true;
            self.check_inittab_line(text, sysv, &mut reported);
        }
        if !has_entries {
            self.line = None;
            self.report(Severity::Medium, FindingKind::NoEntries);
        }
    }

    fn check_inittab_line(&mut self, text: &[u8], sysv: bool, reported: &mut Reported) {
        let text = self.check_nul(text);
        if text.len() > MAX_LINE_LEN {
            self.report(Severity::High, FindingKind::LongLine);
            return;
        }
        if text.ends_with(b"\\") {
            self.report(Severity::Medium, FindingKind::LineContinuation);
        }
        let Some(entry) = Entry::parse(text) else {
            self.report(Severity::Medium, FindingKind::FieldCount);
            return;
        };

        let mut starts = true;
        let mut ask_first = false;
        match entry.action {
            Action::BusyBox { ask_first: ask } => ask_first = ask,
            Action::SysV { starts: does_start } => {
                starts = does_start;
                if !reported.sysv {
                    reported.sysv = true;
                    self.report(Severity::Medium, FindingKind::SysVForm);
                }
            }
            Action::Procd { ask_first: ask } => {
                ask_first = ask;
                if !reported.procd {
                    reported.procd = true;
                    self.report(Severity::Medium, FindingKind::ProcdForm);
                }
            }
            Action::Missing => self.report(Severity::Medium, FindingKind::ActionMissing),
            // In the SysV form actions are not judged.
            Action::Unknown if sysv => {}
            Action::Unknown => self.report(Severity::Medium, FindingKind::ActionUnknown),
        }
        if !sysv && !reported.runlevels && !trim_start(entry.runlevels).is_empty() {
            reported.runlevels = true;
            self.report(Severity::Low, FindingKind::RunlevelsIgnored);
        }
        if !starts {
            return;
        }

        // `-` marks a login shell in BusyBox, `+` and `@` are marks of SysV.
        let mut process = trim_start(entry.process);
        while let [b'-' | b'+' | b'@', rest @ ..] = process {
            process = trim_start(rest);
        }
        if process.is_empty() {
            self.report(Severity::Medium, FindingKind::ProcessMissing);
            return;
        }
        let has_hash = process
            .windows(2)
            .any(|pair| matches!(pair, [before, b'#'] if !is_blank(*before)));
        if has_hash {
            self.report(Severity::Medium, FindingKind::HashInCommand);
        }
        let mut buffer = [0u8; MAX_LINE_LEN];
        if let Some(command) = copy(process, &mut buffer) {
            self.check_text(command, Origin::Console { ask_first }, MAX_DEPTH);
        }
    }

    /// Reports a NUL byte and returns the text in front of it.
    pub(crate) fn check_nul<'a>(&mut self, text: &'a [u8]) -> &'a [u8] {
        match text.iter().position(|&byte| byte == 0) {
            Some(length) => {
                self.report(Severity::High, FindingKind::NulByte);
                text.get(..length).unwrap_or_default()
            }
            None => text,
        }
    }
}

/// Copies the text to the start of the buffer. `None` if it does not fit.
pub(crate) fn copy<'b>(text: &[u8], buffer: &'b mut [u8]) -> Option<&'b mut [u8]> {
    let target = buffer.get_mut(..text.len())?;
    target.copy_from_slice(text);
    Some(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actions() {
        assert!(Action::of(b"askfirst") == Action::BusyBox { ask_first: true });
        assert!(Action::of(b"respawn") == Action::BusyBox { ask_first: false });
        assert!(Action::of(b"Respawn") == Action::Unknown);
        assert!(Action::of(b" respawn") == Action::Unknown);
        assert!(Action::of(b"InitDefault") == Action::SysV { starts: false });
        assert!(Action::of(b"bootwait") == Action::SysV { starts: true });
        assert!(Action::of(b"askconsole") == Action::Procd { ask_first: true });
        assert!(Action::of(b"") == Action::Missing);
        assert!(Action::of(b" ") == Action::Missing);
    }

    #[test]
    fn fields() {
        assert!(Entry::parse(b"a:b:once").is_none());
        let entry = Entry::parse(b"tty1:2:once:a:b").expect("four fields");
        assert_eq!(entry.runlevels, b"2");
        assert_eq!(entry.process, b"a:b");
    }

    #[test]
    fn copies_only_what_fits() {
        let mut buffer = [0u8; 3];
        assert_eq!(copy(b"ab", &mut buffer).map(|text| text.len()), Some(2));
        assert_eq!(copy(b"abc", &mut buffer).map(|text| text.len()), Some(3));
        assert!(copy(b"abcd", &mut buffer).is_none());
    }
}
