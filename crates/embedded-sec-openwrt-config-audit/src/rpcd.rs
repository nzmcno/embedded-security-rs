//! `/etc/config/rpcd`: who may log in to the web interface.

use crate::document::{Document, Value};
use crate::finding::{Finding, FindingKind, Report, Severity};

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
            // Also `$p$` with the name of a user in /etc/shadow.
            Value::Text(hash) if hash.starts_with("$") => None,
            Value::Text(_) => Some((Severity::Medium, FindingKind::LoginPlainPassword)),
        };
        if let Some((severity, kind)) = result {
            report.add(Finding::new(severity, kind).at(line).option("password"));
        }

        let mut everything = false;
        login.words("write", &mut |group| everything |= group.is("*"));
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
