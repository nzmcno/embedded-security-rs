//! `/etc/config/dhcp`.

use crate::document::{Document, Flag, Words};
use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::policy::Policy;

pub(crate) fn audit<const N: usize>(
    document: &Document<'_, N>,
    policy: &Policy<'_>,
    report: &mut dyn Report,
) {
    for server in document.entries("dnsmasq") {
        // Both are on if missing or unclear.
        for (option, severity, kind) in [
            (
                "rebind_protection",
                Severity::Medium,
                FindingKind::DnsRebindOff,
            ),
            ("localservice", Severity::Low, FindingKind::DnsNotOnlyLocal),
        ] {
            if server.flag(option, Words::Script, report) == Flag::Off {
                report.add(
                    Finding::new(severity, kind)
                        .at(server.line_of(option))
                        .option(option),
                );
            }
        }
    }
    for pool in document.entries("dhcp") {
        let mut outside = false;
        pool.words("interface", &mut |name| outside |= policy.is_outside(name));
        let ignored = pool.flag("ignore", Words::Script, report) == Flag::On;
        if outside && !ignored {
            report.add(
                Finding::new(Severity::Medium, FindingKind::DhcpOutside)
                    .at(pool.line_of("ignore"))
                    .option("ignore"),
            );
        }
    }
}
