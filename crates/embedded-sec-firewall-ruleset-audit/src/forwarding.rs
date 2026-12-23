//! Port forwards in the table `nat`.

use crate::condition::meets;
use crate::finding::{FindingKind, Findings, Location, Places, Severity};
use crate::model::Model;
use crate::net::Family;
use crate::packet::{admits_public, number};
use crate::rule::{Rule, Target};
use crate::settings::{ManagedPort, Settings, MAX_PORTS};

/// Reports every `DNAT` and `REDIRECT` that packets from outside can reach, and rules
/// that may be a forward because their target is not known.
pub(crate) fn check<const C: usize, const R: usize, const F: usize>(
    model: &mut Model<'_, C, R>,
    family: Family,
    settings: &Settings<'_>,
    findings: &mut Findings<F>,
) {
    let Some(start) = model.find(b"PREROUTING") else {
        return;
    };
    model.mark_reached(start, 1);
    let mut unclear = Places::NONE;
    for rule in model.rules() {
        if rule.target == Target::Unclear && model.is_reached(rule, 1) {
            unclear.add(Location::new(family, model.place_of(rule)));
        }
        let Target::Translate(low, high) = rule.target else {
            continue;
        };
        let is_loopback = rule
            .input
            .as_ref()
            .is_some_and(|input| !input.negated && input.value.is_loopback());
        if !model.is_reached(rule, 1) || is_loopback {
            continue;
        }
        let managed = settings
            .ports
            .iter()
            .take(MAX_PORTS)
            .find(|port| concerns(rule, port, low, high));
        let (kind, severity) = match managed {
            _ if rule.destination_ports.is_none() => (FindingKind::ForwardAll, Severity::Medium),
            Some(port) => (FindingKind::ManagedForward(*port), Severity::Medium),
            None => (FindingKind::PortForward, Severity::Low),
        };
        // A rule that takes no packet from the sample addresses is limited to some
        // senders.
        let severity = if admits_public(&rule.source, family) {
            severity
        } else {
            Severity::Info
        };
        let here = Location::new(family, model.place_of(rule));
        findings.report(severity, kind, here);
    }
    unclear.report(Severity::Low, FindingKind::RuleUnclear, findings);
}

/// The forward takes packets to this port, or sends them there.
fn concerns(rule: &Rule<'_>, port: &ManagedPort, low: u16, high: u16) -> bool {
    let protocol = number(port.transport);
    let has_protocol = meets(&rule.protocol, |value| *value == protocol);
    let is_new_port = low != 0 && low <= port.port && port.port <= high;
    let is_old_port = meets(&rule.destination_ports, |ports| ports.contains(port.port));
    has_protocol && (is_new_port || is_old_port)
}
