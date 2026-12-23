//! Which files TFTP hands out. Who gets them is judged in `exposure`.

use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::reader::{named, Seen};
use crate::text::Word;

/// Directories with secrets or settings of the system, at any depth.
const SENSITIVE: [&str; 5] = ["dev", "etc", "proc", "root", "sys"];

/// Directories that hold much more than files for TFTP. Those below them are fine.
const WIDE: [&str; 11] = [
    "boot", "home", "lib", "media", "mnt", "overlay", "rom", "run", "tmp", "usr", "var",
];

/// `as_root`: dnsmasq keeps root rights.
pub(crate) fn audit(files: &[&[u8]], seen: &Seen, as_root: bool, report: &mut dyn Report) {
    let Some(enabled) = seen.place("enable-tftp") else {
        return;
    };
    let mut has_common_root = false;
    let mut has_root = false;
    for setting in named(files, "tftp-root") {
        let (directory, interface) = setting.value.cut(b',');
        if directory.is_empty() {
            report.add(setting.finding(Severity::Medium, FindingKind::ValueMalformed));
            continue;
        }
        has_root = true;
        has_common_root |= interface.map_or(true, Word::is_empty);
        if let Some(severity) = breadth(directory) {
            report.add(setting.finding(severity, FindingKind::TftpRootBroad));
        }
    }
    let is_secure = seen.has("tftp-secure") && !as_root;
    if !has_common_root {
        let severity = if has_root || is_secure {
            Severity::Medium
        } else {
            Severity::High
        };
        report.add(
            Finding::new(severity, FindingKind::TftpNoRoot)
                .at(Some(enabled))
                .option("tftp-root"),
        );
    }
    let at_enable = |severity, kind| Finding::new(severity, kind).at(Some(enabled));
    if as_root {
        report.add(
            at_enable(Severity::Medium, FindingKind::TftpAsRoot)
                .related(seen.place("tftp-secure")),
        );
    } else if !is_secure {
        report.add(at_enable(Severity::Low, FindingKind::TftpNotSecure).option("tftp-secure"));
    }
    let kind = FindingKind::TftpNoFail;
    seen.report("tftp-no-fail", Severity::Low, kind, report);
    let kind = FindingKind::TftpUniqueRoot;
    seen.report("tftp-unique-root", Severity::Info, kind, report);
    report.add(at_enable(Severity::Low, FindingKind::TftpContent));
}

/// `None` if the directory looks as if it was made for the purpose.
fn breadth(directory: Word<'_>) -> Option<Severity> {
    let mut parts = directory
        .split(b'/')
        .filter(|part| !part.is_empty() && !part.is("."));
    let Some(first) = parts.next() else {
        return Some(Severity::High);
    };
    let mut is_deep = false;
    let mut goes_up = first.is("..");
    for part in parts {
        is_deep = true;
        goes_up |= part.is("..");
    }
    if goes_up {
        Some(Severity::High)
    } else if SENSITIVE.iter().any(|name| first.is(name))
        || (!is_deep && WIDE.iter().any(|name| first.is(name)))
    {
        Some(Severity::Medium)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directories() {
        for (directory, severity) in [
            ("/", Some(Severity::High)),
            ("//.", Some(Severity::High)),
            ("/srv/tftp/..", Some(Severity::High)),
            ("/etc", Some(Severity::Medium)),
            ("/etc/config/", Some(Severity::Medium)),
            ("/var/", Some(Severity::Medium)),
            ("/var/lib/tftpboot", None),
            ("/srv/tftp", None),
            ("/tftpboot", None),
        ] {
            let word = Word::new(directory.as_bytes());
            assert_eq!(breadth(word), severity, "{directory}");
        }
    }
}
