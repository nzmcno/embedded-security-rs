//! `/etc/config/dropbear`.

use crate::document::{Document, Entry, Flag, Words};
use crate::finding::{Finding, FindingKind, Marked, Report, Severity};
use crate::policy::Policy;

/// Used if `Port` is missing.
const DEFAULT_PORT: u32 = 22;

/// Where the server can be reached if the firewall allows it.
#[derive(Clone, Copy)]
enum Reach {
    Outside,
    Everywhere,
    Inside,
}

pub(crate) fn audit<const N: usize>(
    document: &Document<'_, N>,
    policy: &Policy<'_>,
    report: &mut dyn Report,
) {
    for server in document.entries("dropbear") {
        // On if missing or unclear.
        let inactive = server.flag("enable", Words::Script, report) == Flag::Off;
        let mut report = Marked {
            report: &mut *report,
            inactive,
        };
        judge(&server, policy, &mut report);
    }
}

fn judge<const N: usize>(server: &Entry<'_, '_, N>, policy: &Policy<'_>, report: &mut dyn Report) {
    // DirectInterface wins if both are set.
    let direct = !server.value("DirectInterface").is_absent();
    let option = if direct {
        "DirectInterface"
    } else {
        "Interface"
    };
    let (interface, line) = server.single(option);
    let mut outside = false;
    server.words(option, &mut |name| outside |= policy.is_outside(name));
    let reach = if outside {
        Reach::Outside
    } else if interface.is_absent() {
        Reach::Everywhere
    } else {
        Reach::Inside
    };
    match reach {
        Reach::Outside => report.add(
            Finding::new(Severity::Medium, FindingKind::SshListensOutside)
                .at(line)
                .option(option),
        ),
        Reach::Everywhere => report.add(
            Finding::new(Severity::Low, FindingKind::SshListensEverywhere)
                .at(line)
                .option(option),
        ),
        Reach::Inside => {}
    }

    // These three are on if they are missing or unclear.
    let password = server.flag("PasswordAuth", Words::Script, report) != Flag::Off;
    let root_password = server.flag("RootPasswordAuth", Words::Script, report) != Flag::Off;
    let root = server.flag("RootLogin", Words::Script, report) != Flag::Off;
    if password {
        let (option, severity, kind) = if root && root_password {
            let severity = match reach {
                Reach::Outside => Severity::High,
                Reach::Everywhere => Severity::Medium,
                Reach::Inside => Severity::Low,
            };
            ("RootPasswordAuth", severity, FindingKind::SshRootPassword)
        } else {
            let severity = match reach {
                Reach::Outside => Severity::Medium,
                Reach::Everywhere => Severity::Low,
                Reach::Inside => Severity::Info,
            };
            ("PasswordAuth", severity, FindingKind::SshPassword)
        };
        report.add(
            Finding::new(severity, kind)
                .at(server.line_of(option))
                .option(option),
        );
    }
    if server.flag("GatewayPorts", Words::Script, report) == Flag::On {
        report.add(
            Finding::new(Severity::Low, FindingKind::SshGatewayPorts)
                .at(server.line_of("GatewayPorts"))
                .option("GatewayPorts"),
        );
    }

    let (port, line) = server.single("Port");
    let number = if port.is_absent() {
        Some(DEFAULT_PORT)
    } else {
        port.text().and_then(|port| port.number())
    };
    let result = match number.map(u16::try_from) {
        Some(Ok(port)) if port != 0 => {
            if policy.management_ports().contains(&port) {
                None
            } else {
                Some((Severity::Info, FindingKind::PortNotInPolicy))
            }
        }
        _ => Some((Severity::Low, FindingKind::ValueUnclear)),
    };
    if let Some((severity, kind)) = result {
        report.add(Finding::new(severity, kind).at(line).option("Port"));
    }
}
