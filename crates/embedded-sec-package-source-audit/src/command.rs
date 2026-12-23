//! Shell commands that apt runs. Only the places of their programs are judged.

use crate::finding::{FindingKind, Report, Severity};
use crate::place::{spot, Spot};
use crate::text::words;

/// Words before the name of a program.
const BEFORE: [&[u8]; 17] = [
    b"if", b"then", b"elif", b"else", b"while", b"until", b"do", b"!", b"{", b"exec", b"command",
    b"env", b"nice", b"nohup", b"sudo", b"time", b"eval",
];

/// Programs that run the file named after them.
const RUNNERS: [&[u8]; 13] = [
    b"sh", b"ash", b"bash", b"dash", b"busybox", b".", b"source", b"python", b"python3", b"perl",
    b"ruby", b"lua", b"node",
];

/// Reports that a command runs, and where its programs are.
pub(crate) fn judge(command: &[u8], line: u32, report: &mut Report<'_>) {
    let mut worst = Spot::Usual;
    for part in command.split(|byte| b";&|()`\"'".contains(byte)) {
        // Whether the next word can be a program or a script.
        let mut is_program = true;
        for word in words(part) {
            if !is_program {
                break;
            }
            let is_assignment = !word.starts_with(b"/") && word.contains(&b'=');
            if BEFORE.contains(&word) || is_assignment || word.starts_with(b"-") {
                continue;
            }
            let place = spot(word);
            if place == Spot::Writable || worst == Spot::Usual {
                worst = place;
            }
            let base = word.rsplit(|byte| *byte == b'/').next().unwrap_or(word);
            is_program = RUNNERS.contains(&base);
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
        ] {
            let mut code = "";
            let mut sink = |finding: Finding| code = finding.kind.code();
            judge(command.as_bytes(), 1, &mut Report::new(&mut sink));
            assert_eq!(code, expected, "{command}");
        }
    }
}
