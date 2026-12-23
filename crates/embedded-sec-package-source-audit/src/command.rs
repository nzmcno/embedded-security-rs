//! Shell commands that apt runs. Only the places of their programs are judged.

use crate::finding::{FindingKind, Report, Severity};
use crate::place::{spot, Spot};
use crate::text::words;

/// Words of the shell before the name of a program.
const BEFORE: [&[u8]; 12] = [
    b"if", b"then", b"elif", b"else", b"while", b"until", b"do", b"!", b"{", b"exec", b"command",
    b"eval",
];

/// Programs that start the program named after them.
const STARTERS: [&[u8]; 12] = [
    b"env", b"nice", b"nohup", b"sudo", b"doas", b"time", b"timeout", b"ionice", b"chrt",
    b"setsid", b"stdbuf", b"xargs",
];

/// Options of those with a value that is no number.
const WITH_VALUE: [&[u8]; 6] = [b"-u", b"-g", b"-s", b"-k", b"--user", b"--group"];

/// Programs that run the file named after them.
const RUNNERS: [&[u8]; 13] = [
    b"sh", b"ash", b"bash", b"dash", b"busybox", b".", b"source", b"python", b"python3", b"perl",
    b"ruby", b"lua", b"node",
];

/// Reports that a command runs, and where its programs are.
pub(crate) fn judge(command: &[u8], line: u32, report: &mut Report<'_>) {
    let mut worst = Spot::Usual;
    for part in command.split(|byte| b";&|()`\"'".contains(byte)) {
        // Whether a program that starts others came before.
        let mut is_started = false;
        let mut is_value = false;
        for word in words(part) {
            let is_path = word.starts_with(b"/");
            if core::mem::take(&mut is_value) && !is_path {
                continue;
            }
            if word.starts_with(b"-") {
                is_value = is_started && WITH_VALUE.contains(&word);
                continue;
            }
            // A priority or a time, such as `10` or `5s`.
            let is_number = is_started && word.first().is_some_and(u8::is_ascii_digit);
            let is_assignment = !is_path && word.contains(&b'=');
            if BEFORE.contains(&word) || is_assignment || is_number {
                continue;
            }
            let place = spot(word);
            if place == Spot::Writable || worst == Spot::Usual {
                worst = place;
            }
            let base = word.rsplit(|byte| *byte == b'/').next().unwrap_or(word);
            if STARTERS.contains(&base) {
                is_started = true;
            } else if !RUNNERS.contains(&base) {
                // What follows are arguments.
                break;
            }
        }
    }
    match worst {
        Spot::Usual => report.add(line, Severity::Info, FindingKind::Hook),
        Spot::User => report.add(line, Severity::Medium, FindingKind::UserPlace),
        Spot::Writable => report.add(line, Severity::High, FindingKind::WritablePlace),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Finding;

    #[test]
    fn programs() {
        for (command, expected) in [
            ("/usr/sbin/dpkg-preconfigure --apt || true", "PKG-HOOK"),
            ("/tmp/a", "PKG-WRITABLE-PLACE"),
            ("true; A=/x /tmp/a", "PKG-WRITABLE-PLACE"),
            ("if [ -x /tmp/a ]; then /tmp/a; fi", "PKG-WRITABLE-PLACE"),
            ("sh -e /var/tmp/a", "PKG-WRITABLE-PLACE"),
            ("/bin/sh -c '/tmp/a'", "PKG-WRITABLE-PLACE"),
            ("/home/a/b && /tmp/a && /usr/bin/a", "PKG-WRITABLE-PLACE"),
            ("python3 /home/a/b.py", "PKG-USER-PLACE"),
            ("touch /tmp/a", "PKG-HOOK"),
            ("", "PKG-HOOK"),
            // Programs that start others.
            ("/usr/bin/env A=1 /tmp/a", "PKG-WRITABLE-PLACE"),
            ("nice -n 5 /tmp/a", "PKG-WRITABLE-PLACE"),
            ("timeout -k 5s 10 ionice -c 3 sh /tmp/a", "PKG-WRITABLE-PLACE"),
            ("/usr/bin/sudo -u own /tmp/a", "PKG-WRITABLE-PLACE"),
            ("sudo -n touch /tmp/a", "PKG-HOOK"),
            ("timeout 10 touch /tmp/a", "PKG-HOOK"),
        ] {
            let mut code = "";
            let mut sink = |finding: Finding| code = finding.kind.code();
            judge(command.as_bytes(), 1, &mut Report::new(&mut sink));
            assert_eq!(code, expected, "{command}");
        }
    }
}
