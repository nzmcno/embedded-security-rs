//! `/etc/config/rpcd`: who may log in to the web interface.

use crate::document::{Document, Value};
use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::text::Text;

/// Beginnings of password hashes, without MD5. `$p$` stands for the password of a
/// user in `/etc/shadow`.
const HASHES: &[&str] = &[
    "$p$", "$2a$", "$2b$", "$2x$", "$2y$", "$5$", "$6$", "$7$", "$y$", "$gy$",
];

/// `*`, and patterns such as `**` that fit every name too.
fn is_everything(pattern: Text<'_>) -> bool {
    pattern.contains(b'*') && pattern.bytes().all(|byte| matches!(byte, b'*' | b'?'))
}

pub(crate) fn audit<const N: usize>(document: &Document<'_, N>, report: &mut dyn Report) {
    for login in document.entries("login") {
        let (password, line) = login.single("password");
        let result = match password {
            // rpcd refuses a login without the option, and accepts every
            // password if it is empty.
            Value::Missing => None,
            Value::Empty => Some((Severity::High, FindingKind::LoginEmptyPassword)),
            Value::List => Some((Severity::Medium, FindingKind::ValueUnclear)),
            Value::Text(hash) if hash.starts_with("$1$") => {
                Some((Severity::Medium, FindingKind::LoginWeakHash))
            }
            Value::Text(hash) if HASHES.iter().any(|prefix| hash.starts_with(prefix)) => None,
            Value::Text(_) => Some((Severity::Medium, FindingKind::LoginPlainPassword)),
        };
        if let Some((severity, kind)) = result {
            report.add(Finding::new(severity, kind).at(line).option("password"));
        }

        // rpcd reads lists only: `option write '*'` allows nothing.
        let mut everything = false;
        if matches!(login.value("write"), Value::List) {
            login.elements("write", &mut |group| everything |= is_everything(group));
        }
        let is_root = login
            .value("username")
            .text()
            .is_some_and(|name| name.is("root"));
        if everything && !is_root {
            report.add(
                Finding::new(Severity::Low, FindingKind::LoginFullAccess)
                    .at(login.line_of("write"))
                    .option("write"),
            );
        }
    }
}
