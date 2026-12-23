//! `/etc/config/uhttpd`.

use crate::document::{Document, Entry, Flag, Words};
use crate::finding::{Finding, FindingKind, Report, Severity, Tally};
use crate::policy::Policy;
use crate::text::Text;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// No address, or the unspecified one.
    All,
    Loopback,
    One,
    /// A name or something else.
    Unclear,
}

/// Reads `80`, `192.0.2.1:80` or `[2001:db8::1]:80`: the port is after the last
/// colon.
fn read_listener(text: Text<'_>) -> (Scope, Option<u16>) {
    let (address, port) = match text.split_last(b':') {
        Some((address, port)) => (Some(address), port),
        None => (None, text),
    };
    let port = port
        .number()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0);
    let scope = match address.filter(|address| !address.is_empty()) {
        None => Scope::All,
        Some(address) => {
            let inner = address.split(|byte| matches!(byte, b'[' | b']')).next();
            match inner.and_then(Text::address) {
                Some(address) if address.is_unspecified() => Scope::All,
                Some(address) if address.is_loopback() => Scope::Loopback,
                Some(_) => Scope::One,
                None => Scope::Unclear,
            }
        }
    };
    (scope, port)
}

pub(crate) fn audit<const N: usize>(
    document: &Document<'_, N>,
    policy: &Policy<'_>,
    report: &mut dyn Report,
) {
    for server in document.entries("uhttpd") {
        judge(&server, policy, report);
    }
}

fn judge<const N: usize>(server: &Entry<'_, '_, N>, policy: &Policy<'_>, report: &mut dyn Report) {
    let mut everywhere = Tally::NONE;
    let mut unclear = Tally::NONE;
    let mut unlisted = Tally::NONE;
    let mut any = false;
    // Listeners that other hosts can reach.
    let mut http = false;
    let mut https = false;
    for (option, reachable) in [("listen_http", &mut http), ("listen_https", &mut https)] {
        let line = server.line_of(option);
        server.words(option, &mut |text| {
            let (scope, port) = read_listener(text);
            any = true;
            if scope == Scope::All {
                everywhere.add(line);
            }
            if scope == Scope::Unclear || port.is_none() {
                unclear.add(line);
            }
            if scope != Scope::Loopback {
                *reachable = true;
                if port.is_some_and(|port| !policy.management_ports().contains(&port)) {
                    unlisted.add(line);
                }
            }
        });
    }
    if !any {
        report.add(Finding::new(Severity::Low, FindingKind::HttpNoListener).at(server.line));
    }
    everywhere.report(Severity::Low, FindingKind::HttpListensEverywhere, report);
    unclear.report(Severity::Low, FindingKind::ValueUnclear, report);
    unlisted.report(Severity::Info, FindingKind::PortNotInPolicy, report);

    let redirects = server.flag("redirect_https", Words::Script, report) == Flag::On;
    if http && !https {
        report.add(
            Finding::new(Severity::Medium, FindingKind::HttpOnly)
                .at(server.line_of("listen_http"))
                .option("listen_http"),
        );
    } else if http && !redirects {
        report.add(
            Finding::new(Severity::Low, FindingKind::HttpNoRedirect)
                .at(server.line_of("redirect_https"))
                .option("redirect_https"),
        );
    }
    if https {
        for option in ["cert", "key"] {
            let (value, line) = server.single(option);
            if value.is_absent() {
                report.add(
                    Finding::new(Severity::Low, FindingKind::HttpNoCertificate)
                        .at(line)
                        .option(option),
                );
            }
        }
    }
    if server.flag("rfc1918_filter", Words::Script, report) != Flag::On {
        report.add(
            Finding::new(Severity::Low, FindingKind::HttpPrivateFilterOff)
                .at(server.line_of("rfc1918_filter"))
                .option("rfc1918_filter"),
        );
    }
    judge_ubus(server, report);
}

fn judge_ubus<const N: usize>(server: &Entry<'_, '_, N>, report: &mut dyn Report) {
    for (option, kind) in [
        ("cgi_prefix", FindingKind::HttpCgi),
        ("ubus_prefix", FindingKind::HttpUbus),
    ] {
        let (value, line) = server.single(option);
        if !value.is_absent() {
            report.add(Finding::new(Severity::Info, kind).at(line).option(option));
        }
    }
    let has_ubus = !server.value("ubus_prefix").is_absent();
    for (option, severity, kind) in [
        ("ubus_cors", Severity::Medium, FindingKind::HttpUbusCors),
        ("no_ubusauth", Severity::High, FindingKind::HttpUbusNoAuth),
    ] {
        // Off if missing or unclear; without a prefix there is no ubus.
        if server.flag(option, Words::Script, report) == Flag::On && has_ubus {
            report.add(
                Finding::new(severity, kind)
                    .at(server.line_of(option))
                    .option(option),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listeners() {
        for (raw, scope, port) in [
            ("80", Scope::All, Some(80)),
            (":80", Scope::All, Some(80)),
            ("0.0.0.0:443", Scope::All, Some(443)),
            ("[::]:443", Scope::All, Some(443)),
            ("127.0.0.1:80", Scope::Loopback, Some(80)),
            ("[::1]:80", Scope::Loopback, Some(80)),
            ("192.0.2.1:8080", Scope::One, Some(8080)),
            ("[2001:db8::1]:80", Scope::One, Some(80)),
            ("router.example:80", Scope::Unclear, Some(80)),
            ("192.0.2.1:http", Scope::One, None),
            ("70000", Scope::All, None),
            ("0", Scope::All, None),
        ] {
            let (found, number) = read_listener(Text::scan(raw.as_bytes()).text);
            assert!(found == scope, "{raw}");
            assert_eq!(number, port, "{raw}");
        }
    }
}
