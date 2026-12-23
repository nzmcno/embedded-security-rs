//! Interfaces and ports.

use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::policy::{is_loopback, Policy, Reach};
use crate::reader::{Setting, Values};
use crate::settings::Key;
use crate::values::{transport, Transport};

pub(crate) fn check(
    policy: &Policy<'_>,
    global: &Values<'_>,
    has_host_limit: bool,
    report: &mut dyn Report,
) {
    let scale = |severity: Severity| {
        if policy.has_firewall() {
            severity.min(Severity::Low)
        } else if has_host_limit {
            severity.lower()
        } else {
            severity
        }
    };
    let interfaces = global
        .get(Key::Interfaces)
        .filter(|setting| setting.value.interfaces().next().is_some());
    let binds = global.flag(Key::BindInterfacesOnly, false, false);
    // Up to 3.5.3 the tools of ksmbd did not pass it on to the kernel.
    let bind_works = policy.is_samba() || !policy.may_be_before(3, 5, 4);

    match interfaces {
        Some(interfaces) if binds && bind_works => {
            check_interfaces(interfaces, policy, scale, report);
        }
        _ => {
            if let Some(interfaces) = interfaces {
                report.add(if binds {
                    interfaces.finding(Severity::Medium, FindingKind::BindIgnored)
                } else {
                    interfaces.finding(Severity::Low, FindingKind::BindMissing)
                });
            } else if binds {
                if let Some(bind) = global.get(Key::BindInterfacesOnly) {
                    report.add(bind.finding(Severity::Low, FindingKind::NoEffect));
                }
            }
            let severity = if policy.names_outside() {
                Severity::High
            } else {
                Severity::Medium
            };
            report.add(Finding::new(scale(severity), FindingKind::Everywhere));
        }
    }

    if let Some(ports) = global.filled(Key::Ports) {
        check_ports(ports, report);
    }
    if policy.is_samba() {
        if !global.flag(Key::DisableNetbios, false, false) {
            report.add(Finding::new(Severity::Info, FindingKind::Netbios));
        }
        if let Some(wins) = global.get(Key::WinsSupport) {
            if wins.flag() != Some(false) {
                report.add(wins.finding(Severity::Low, FindingKind::Wins));
            }
        }
    }
}

/// Judges the interfaces of a server that is limited to them.
fn check_interfaces(
    interfaces: Setting<'_>,
    policy: &Policy<'_>,
    scale: impl Fn(Severity) -> Severity,
    report: &mut dyn Report,
) {
    let mut outside = 0_u32;
    let mut unknown = 0_u32;
    let mut has_loopback = false;
    for entry in interfaces.value.interfaces() {
        has_loopback |= is_loopback(entry);
        match policy.reach(entry) {
            Reach::Outside => outside = outside.saturating_add(1),
            Reach::Unknown => unknown = unknown.saturating_add(1),
            Reach::Inside => {}
        }
    }
    for (count, severity, kind) in [
        (outside, Severity::High, FindingKind::Outside),
        (unknown, Severity::Medium, FindingKind::InterfaceUnknown),
    ] {
        if count > 0 {
            let mut finding = interfaces.finding(scale(severity), kind);
            finding.count = count;
            report.add(finding);
        }
    }
    if policy.is_samba() && !has_loopback {
        report.add(interfaces.finding(Severity::Info, FindingKind::LoopbackMissing));
    }
}

/// Judges the ports: a list in Samba, one number in ksmbd.
fn check_ports(ports: Setting<'_>, report: &mut dyn Report) {
    let mut has_quic = false;
    let mut has_unusual = false;
    for (transport, port) in ports.value.words().filter_map(transport) {
        has_quic |= transport == Transport::Quic;
        has_unusual |= port != transport.usual_port();
    }
    if has_quic {
        report.add(ports.finding(Severity::Low, FindingKind::Quic));
    }
    if has_unusual {
        report.add(ports.finding(Severity::Info, FindingKind::Port));
    }
}
