//! DHCP settings that do not depend on an interface of this machine.

use core::net::IpAddr;

use crate::finding::{FindingKind, Report, Severity, Tally};
use crate::reader::{settings, Setting};
use crate::text::Word;

pub(crate) fn audit(files: &[&[u8]], report: &mut dyn Report) {
    let mut routing = Tally::NONE;
    for setting in settings(files) {
        match setting.name() {
            "dhcp-relay" => {
                // After the local address: a server, an interface, or both.
                let names_interface = setting
                    .items()
                    .skip(1)
                    .any(|item| item.cut(b'#').0.address().is_none());
                if !names_interface {
                    report.add(setting.finding(Severity::Low, FindingKind::RelayReplies));
                }
            }
            "leasequery" => {
                let prefix = setting.value.cut(b'/').1.and_then(Word::number);
                if setting.value.is_empty() || prefix == Some(0) {
                    report.add(setting.finding(Severity::Low, FindingKind::LeasequeryOpen));
                }
            }
            "dhcp-option" | "dhcp-option-force" => {
                if sets_routing(&setting) {
                    routing.add(setting.place);
                }
            }
            _ => {}
        }
    }
    routing.report(Severity::Info, FindingKind::ClientRouting, report);
}

/// Whether the option tells clients to use another machine as router, DNS server or
/// source of proxy settings.
fn sets_routing(setting: &Setting<'_>) -> bool {
    let mut items = setting.items();
    while let Some(item) = items.next() {
        // The number has another meaning inside such an option.
        if ["encap:", "vi-encap:", "vendor:"]
            .iter()
            .any(|prefix| item.starts_with(prefix))
        {
            return false;
        }
        let is_routing = if let Some(name) = item.strip_prefix("option6:") {
            name.is("23") || name.is("dns-server")
        } else if let Some(name) = item.strip_prefix("option:") {
            ["router", "dns-server", "classless-static-route"]
                .iter()
                .any(|own| name.is(own))
        } else if let Some(number) = item.number() {
            // Router, DNS servers, static routes in three forms, proxy (WPAD).
            matches!(number, 3 | 6 | 33 | 121 | 249 | 252)
        } else {
            // A tag.
            continue;
        };
        // Without a value, the option is not sent.
        return is_routing && items.any(|value| !is_this_machine(value));
    }
    false
}

/// The addresses that dnsmasq replaces with its own.
fn is_this_machine(value: Word<'_>) -> bool {
    match value.address() {
        Some(IpAddr::V4(address)) => address.is_unspecified(),
        Some(IpAddr::V6(address)) => {
            matches!(address.segments(), [0 | 0xFD00 | 0xFE80, 0, 0, 0, 0, 0, 0, 0])
        }
        None => false,
    }
}
