//! Judges what the rules do together: what is open, and which rules do nothing.

use crate::compare::{decide, TextRules, Work};
use crate::finding::{Finding, FindingKind, Report, Severity, Tally};
use crate::net::Net;
use crate::rules::{Block, Rule, RuleSet, MAX_RULES};
use crate::setup::{Network, Setup};

/// Usual ports from 1024 on for remote control and web pages of devices.
const ADMIN_PORTS: [u16; 4] = [3389, 5900, 8080, 8443];

/// What an `allow` really opens, behind the rules before it.
#[derive(Clone, Copy, Default)]
struct Opened {
    anything: bool,
    outer_low: bool,
    inner_low: bool,
    inner_admin: bool,
}

impl Opened {
    fn add(&mut self, block: Block) {
        self.anything = true;
        self.outer_low |= block.outer.low < 1024;
        self.inner_low |= block.inner.low < 1024;
        self.inner_admin |= ADMIN_PORTS.iter().any(|port| block.inner.has(*port));
    }
}

/// Reports on the rules together. `is_own_only` says that programs can surely open
/// ports only for their own device.
pub(crate) fn check(
    set: &RuleSet,
    setup: &Setup<'_>,
    is_own_only: bool,
    report: &mut dyn Report,
) {
    let rules = set.as_slice();
    let open = if is_own_only {
        Severity::Medium
    } else {
        Severity::High
    };
    if rules.is_empty() {
        report.add(Finding::new(open, FindingKind::RulesNone));
        return;
    }

    let mut work = Work::new();
    if set.extra > 0 {
        let mut finding = Finding::new(open, FindingKind::RulesTooMany);
        finding.count = set.extra;
        report.add(finding);
    } else {
        // Requests come from home. They can be for other addresses, unless each
        // program can only ask for its own device.
        let home = if is_own_only { setup.home() } else { &[] };
        if nets(home).any(|net| has_open_end(net, rules, &mut work)) {
            report.add(Finding::new(open, FindingKind::RulesOpenEnd));
        }
    }

    let everything = allows_everything(setup.home(), rules, &mut work);
    if let Some((first, last)) = everything {
        let finding = Finding::new(open, FindingKind::AllowEverything).at(Some(last.line));
        report.add(finding.related((first.line != last.line).then_some(first.line)));
    }

    // What each rule decides. A text can be missing in a request, so only rules
    // without one take something away from the rules behind them.
    let all = Block::of(Net::ALL);
    let mut decides = [false; MAX_RULES];
    let is_known = decide(all, rules, TextRules::Skip, &mut work, &mut |_, index| {
        if let Some(slot) = index.and_then(|index| decides.get_mut(index)) {
            *slot = true;
        }
    });
    let mut opened = [Opened::default(); MAX_RULES];
    decide(all, rules, TextRules::Fit, &mut work, &mut |block, index| {
        if let Some(slot) = index.and_then(|index| opened.get_mut(index)) {
            slot.add(block);
        }
    });

    let mut admin = Tally::NONE;
    let results = decides.into_iter().zip(opened);
    for (index, (rule, (decides, opened))) in rules.iter().zip(results).enumerate() {
        let before = rules.get(..index).unwrap_or(&[]);
        if !decides && !rule.has_text && is_known {
            no_effect(rule, before, &mut work, report);
        } else if !rule.is_allow {
            if let Some(allow) = partly_allowed(rule, before, &mut work) {
                let finding = Finding::new(Severity::Low, FindingKind::DenyPartly);
                report.add(finding.at(Some(rule.line)).related(Some(allow)));
            }
        } else if opened.anything && everything.is_none() {
            if opened.inner_admin {
                admin.add(rule.line);
            }
            low_ports(rule, opened, report);
            addresses(rule, setup.home(), is_own_only, &mut work, report);
        }
    }
    admin.report(Severity::Info, FindingKind::AllowInnerAdmin, report);

    if work.is_incomplete {
        report.add(Finding::new(open, FindingKind::RulesTooComplex));
    }
}

/// The networks, or all addresses if none is stated.
fn nets(home: &[Network]) -> impl Iterator<Item = Net> + '_ {
    home.iter()
        .map(|network| network.net())
        .chain(home.is_empty().then_some(Net::ALL))
}

/// Whether some request fits no rule.
fn has_open_end(net: Net, rules: &[Rule], work: &mut Work) -> bool {
    let block = Block::of(net);
    // The usual last rule. This also works for more rules than can be compared.
    if rules
        .iter()
        .any(|rule| !rule.has_text && block.is_inside(rule.block))
    {
        return false;
    }
    let mut is_open = false;
    decide(block, rules, TextRules::Skip, work, &mut |_, index| {
        is_open |= index.is_none();
    });
    is_open
}

/// Whether rules allow every request for the devices at home. Returns the first and
/// the last rule that this takes.
fn allows_everything<'a>(
    home: &[Network],
    rules: &'a [Rule],
    work: &mut Work,
) -> Option<(&'a Rule, &'a Rule)> {
    let mut first = usize::MAX;
    let mut last = 0;
    let mut has_other = false;
    for net in nets(home) {
        let is_complete = decide(
            Block::of(net),
            rules,
            TextRules::Fit,
            work,
            &mut |_, index| match index {
                Some(index) if rules.get(index).is_some_and(|rule| rule.is_allow) => {
                    first = first.min(index);
                    last = last.max(index);
                }
                _ => has_other = true,
            },
        );
        if !is_complete || has_other {
            return None;
        }
    }
    Some((rules.get(first)?, rules.get(last)?))
}

/// A rule that decides nothing. For a `deny`, it matters whether the rules before it
/// allow what it denies.
fn no_effect(rule: &Rule, before: &[Rule], work: &mut Work, report: &mut dyn Report) {
    let allow = if rule.is_allow {
        None
    } else {
        allowed_before(rule, before, work, &mut |_| true)
    };
    let finding = match allow {
        Some(line) => {
            Finding::new(Severity::Medium, FindingKind::DenyNoEffect).related(Some(line))
        }
        None => {
            let other = before
                .iter()
                .find(|other| !other.has_text && other.block.overlaps(rule.block));
            Finding::new(Severity::Low, FindingKind::RuleNoEffect)
                .related(other.map(|other| other.line))
        }
    };
    report.add(finding.at(Some(rule.line)));
}

/// The line of an `allow` that opens a part of what a `deny` closes. The usual order
/// is no such case: an `allow` with a wider `deny` behind it.
fn partly_allowed(rule: &Rule, before: &[Rule], work: &mut Work) -> Option<u32> {
    if rule.has_text {
        return None;
    }
    allowed_before(rule, before, work, &mut |allow| {
        !allow.block.is_inside(rule.block)
    })
}

/// The first `allow` of those that count and that decide a part of the rule.
fn allowed_before(
    rule: &Rule,
    before: &[Rule],
    work: &mut Work,
    counts: &mut dyn FnMut(&Rule) -> bool,
) -> Option<u32> {
    let mut line: Option<u32> = None;
    let block = rule.block.without_zero()?;
    decide(block, before, TextRules::Skip, work, &mut |_, index| {
        let allow = index
            .and_then(|index| before.get(index))
            .filter(|other| other.is_allow && counts(other));
        if let Some(allow) = allow {
            line = Some(line.map_or(allow.line, |line| line.min(allow.line)));
        }
    });
    line
}

fn low_ports(rule: &Rule, opened: Opened, report: &mut dyn Report) {
    // A rule for one device is probably meant so.
    let severity = if rule.block.net.is_one_address() {
        Severity::Low
    } else {
        Severity::Medium
    };
    for (applies, kind) in [
        (opened.outer_low, FindingKind::AllowOuterLow),
        (opened.inner_low, FindingKind::AllowInnerLow),
    ] {
        if applies {
            report.add(Finding::new(severity, kind).at(Some(rule.line)));
        }
    }
}

fn addresses(
    rule: &Rule,
    home: &[Network],
    is_own_only: bool,
    work: &mut Work,
    report: &mut dyn Report,
) {
    let net = rule.block.net;
    let line = Some(rule.line);
    if !home.is_empty() && !nets(home).any(|home| home.overlaps(net)) {
        // Other programs can open these ports, unless each can only ask for its own
        // device.
        let severity = if is_own_only {
            Severity::Low
        } else {
            Severity::Medium
        };
        report.add(Finding::new(severity, FindingKind::AllowOther).at(line));
        return;
    }
    let is_narrow = if home.is_empty() {
        net.is_private()
    } else {
        is_covered(net, home, work)
    };
    if !is_narrow {
        let severity = if is_own_only {
            Severity::Info
        } else {
            Severity::Medium
        };
        report.add(Finding::new(severity, FindingKind::AllowWide).at(line));
    }
}

/// Whether the networks together contain all addresses. `false` if this is not sure.
fn is_covered(net: Net, home: &[Network], work: &mut Work) -> bool {
    if nets(home).any(|home| net.is_inside(home)) {
        return true;
    }
    let mut set = RuleSet::new();
    for home in nets(home) {
        set.push(Rule {
            is_allow: true,
            block: Block::of(home),
            has_text: false,
            line: 0,
        });
    }
    let mut is_covered = true;
    let is_complete = decide(
        Block::of(net),
        set.as_slice(),
        TextRules::Skip,
        work,
        &mut |_, index| is_covered &= index.is_some(),
    );
    is_complete && is_covered
}
