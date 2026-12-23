//! Checks of single rules and chains: rules without effect, unused chains, counters,
//! and conditions that do not protect.

use crate::condition::meets;
use crate::finding::{FindingKind, Findings, Location, Places, Severity};
use crate::model::Model;
use crate::net::Family;
use crate::packet::{admits_public, number, SOURCE_PORT};
use crate::rule::{flag, state, ChainIndex, Counter, Rule, RuleIndex, Target, UDP};
use crate::settings::{Settings, MAX_PORTS};
use crate::walk::Work;

/// Chains that decide everything and call each other are followed this far.
const ROUNDS: usize = 16;

/// Checks all rules. The built-in chains must have been marked with
/// `Model::mark_reached`; `inbound` holds the bits of INPUT and FORWARD.
pub(crate) fn check<const C: usize, const R: usize, const F: usize>(
    model: &mut Model<'_, C, R>,
    family: Family,
    inbound: u8,
    settings: &Settings<'_>,
    work: &mut Work,
    findings: &mut Findings<F>,
) {
    let mut undecided = Places::NONE;
    let mut unused = Places::NONE;
    let mut silent = Places::NONE;
    for rule in model.rules() {
        let here = Location::new(family, model.place_of(rule));
        if rule.is_undecided() && model.is_reached(rule, u8::MAX) {
            undecided.add(here);
        }
        if rule.counter == Counter::Zero {
            silent.add(here);
        }
        if model.is_reached(rule, inbound)
            && trusts_source_port(rule, family)
            && leads_to_accept(model, rule, family, work)
        {
            let severity = if admits_managed(rule, settings) {
                Severity::Medium
            } else {
                Severity::Low
            };
            findings.report(severity, FindingKind::SourcePort, here);
        }
    }
    for chain in model.chains() {
        if chain.reached_from == 0 && model.rule(chain.first).is_some() {
            unused.add(Location::line_of(family, chain.line));
        }
    }
    undecided.report(Severity::Low, FindingKind::RuleUnclear, findings);
    unused.report(Severity::Low, FindingKind::ChainUnused, findings);
    let has_counted = |rule: &Rule<'_>| rule.counter == Counter::Used;
    if model.rules().iter().any(has_counted) {
        silent.report(Severity::Info, FindingKind::ZeroPackets, findings);
    }
    unreached(model, family, work, findings);
}

/// The rule has no limit on destination ports, or takes a port of the settings.
fn admits_managed(rule: &Rule<'_>, settings: &Settings<'_>) -> bool {
    rule.destination_ports.is_none()
        || settings.ports.iter().take(MAX_PORTS).any(|port| {
            meets(&rule.protocol, |value| *value == number(port.transport))
                && meets(&rule.destination_ports, |ports| ports.contains(port.port))
        })
}

/// The rule takes new connections from public addresses.
fn takes_new(rule: &Rule<'_>, family: Family) -> bool {
    meets(&rule.states, |states| states & state::NEW != 0)
        && meets(&rule.flags, |flags| flag::SYN & flags.mask == flags.set)
        && admits_public(&rule.source, family)
}

/// The rule accepts, or calls a chain in which a rule accepts. Only this one chain is
/// searched, not those that it calls.
fn leads_to_accept<const C: usize, const R: usize>(
    model: &Model<'_, C, R>,
    rule: &Rule<'_>,
    family: Family,
    work: &mut Work,
) -> bool {
    let (Target::Jump(to) | Target::Goto(to)) = rule.target else {
        return rule.target == Target::Accept;
    };
    let mut next = first_rule(model, to);
    while let Some(called) = next.and_then(|next| model.rule(next)) {
        if !work.spend() {
            return false;
        }
        if called.target == Target::Accept && takes_new(called, family) {
            return true;
        }
        next = Some(called.next);
    }
    false
}

/// The rule accepts new connections or passes them to another chain, but only from
/// source ports that exclude an ordinary high one. A client that uses such a port
/// gets in.
fn trusts_source_port(rule: &Rule<'_>, family: Family) -> bool {
    let Some(ports) = &rule.source_ports else {
        return false;
    };
    let may_accept = matches!(
        rule.target,
        Target::Accept | Target::Jump(_) | Target::Goto(_)
    );
    let is_loopback = rule
        .input
        .as_ref()
        .is_some_and(|input| !input.negated && input.value.is_loopback());
    may_accept
        && takes_new(rule, family)
        && !is_loopback
        && ports.value.contains(SOURCE_PORT) == ports.negated
        && !is_dhcp_reply(rule)
}

/// Replies of a DHCP server: UDP 67 to 68, for DHCPv6 547 to 546.
fn is_dhcp_reply(rule: &Rule<'_>) -> bool {
    let (Some(protocol), Some(from), Some(to)) =
        (&rule.protocol, &rule.source_ports, &rule.destination_ports)
    else {
        return false;
    };
    let is_plain = !protocol.negated && !from.negated && !to.negated;
    let is_pair = [(67, 68), (547, 546)].iter().any(|(server, client)| {
        from.value.is_single(*server) && to.value.is_single(*client)
    });
    is_plain && protocol.value == UDP && is_pair
}

/// Marks the chains in which every packet is accepted or dropped.
fn mark_deciding<const C: usize, const R: usize>(model: &mut Model<'_, C, R>) {
    for _ in 0..ROUNDS {
        let mut changed = false;
        for index in 0..model.chains().len() {
            let Ok(index) = ChainIndex::try_from(index) else {
                break;
            };
            if model.chain(index).is_some_and(|chain| !chain.decides) && decides(model, index) {
                if let Some(chain) = model.chain_mut(index) {
                    chain.decides = true;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
}

fn decides<const C: usize, const R: usize>(model: &Model<'_, C, R>, chain: ChainIndex) -> bool {
    let decided = |chain| model.chain(chain).is_some_and(|entry| entry.decides);
    let mut next = first_rule(model, chain);
    while let Some(rule) = next.and_then(|next| model.rule(next)) {
        let always = rule.is_unconditional();
        match rule.target {
            Target::Accept | Target::Drop if always => return true,
            Target::Jump(to) if always && decided(to) => return true,
            Target::Goto(to) if always => return decided(to),
            // Packets may leave the chain here.
            Target::Return | Target::Unclear | Target::Translate(..) => return false,
            Target::Goto(to) if !decided(to) => return false,
            _ => {}
        }
        next = Some(rule.next);
    }
    false
}

fn first_rule<const C: usize, const R: usize>(
    model: &Model<'_, C, R>,
    chain: ChainIndex,
) -> Option<RuleIndex> {
    model.chain(chain).map(|entry| entry.first)
}

/// Reports rules whose packets are all decided by one earlier rule of the chain.
fn unreached<const C: usize, const R: usize, const F: usize>(
    model: &mut Model<'_, C, R>,
    family: Family,
    work: &mut Work,
    findings: &mut Findings<F>,
) {
    mark_deciding(model);
    for index in 0..model.rules().len() {
        let Some(earlier) = RuleIndex::try_from(index).ok().and_then(|i| model.rule(i)) else {
            break;
        };
        let ends = match earlier.target {
            Target::Accept | Target::Drop | Target::Return | Target::Goto(_) => true,
            Target::Jump(to) => model.chain(to).is_some_and(|chain| chain.decides),
            Target::Continue | Target::Unclear | Target::Translate(..) => false,
        };
        if !ends || earlier.dead || earlier.unclear {
            continue;
        }
        let earlier = *earlier;
        let mut hidden = Places::NONE;
        let mut hides_a_block = false;
        let mut next = earlier.next;
        while let Some(later) = model.rule(next) {
            if !work.spend() {
                return;
            }
            let current = next;
            next = later.next;
            if later.dead || !earlier.covers(later) {
                continue;
            }
            hides_a_block |= earlier.target == Target::Accept && later.target == Target::Drop;
            hidden.add(Location::new(family, model.place_of(later)));
            if let Some(later) = model.rule_mut(current) {
                later.dead = true;
            }
        }
        let severity = if hides_a_block {
            Severity::Medium
        } else {
            Severity::Low
        };
        if let Some(finding) = hidden.finding(severity, FindingKind::RuleUnreached) {
            let decider = Location::new(family, model.place_of(&earlier));
            findings.push(finding.related_to(decider));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Words;

    fn rule(text: &str) -> Rule<'_> {
        let mut rule = Rule::new(1, 0, Counter::Absent);
        rule.read(&mut Words::new(text.as_bytes()), Family::V4, |_| None);
        rule
    }

    #[test]
    fn source_ports() {
        for text in [
            "-p udp --sport 53 -j ACCEPT",
            "-p tcp --sport 1:1023 -j ACCEPT",
            "-p tcp ! --sport 1024:65535 -j ACCEPT",
            "-p tcp --sport 20 -m state --state NEW,ESTABLISHED -j ACCEPT",
            "-p udp --sport 67 -j ACCEPT",
            "-p udp --sport 60:70 --dport 68 -j ACCEPT",
            "-p udp --sport 53 -m limit --limit 1/s -j ACCEPT",
            "-p udp ! -s 10.0.0.0/8 --sport 53 -j ACCEPT",
            "-p udp -s 128.0.0.0/1 --sport 53 -j ACCEPT",
        ] {
            assert!(trusts_source_port(&rule(text), Family::V4), "{text}");
        }
        for text in [
            "-p tcp --sport 1024:65535 --dport 22 -j ACCEPT",
            "-p tcp ! --sport 1:1023 -j ACCEPT",
            "-p udp --sport 53 -j DROP",
            "-p udp --sport 53 -m state --state RELATED,ESTABLISHED -j ACCEPT",
            "-p tcp ! --syn --sport 80 -j ACCEPT",
            "-p udp --sport 67 --dport 68 -j ACCEPT",
            "-p udp -s 192.0.2.53 --sport 53 -j ACCEPT",
            "-i lo -p udp --sport 53 -j ACCEPT",
            "-p tcp --dport 22 -j ACCEPT",
        ] {
            assert!(!trusts_source_port(&rule(text), Family::V4), "{text}");
        }
    }
}
