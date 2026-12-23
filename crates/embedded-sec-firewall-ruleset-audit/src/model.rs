//! Reads one table of the text into chains and rules.

use core::mem;

use crate::finding::{Chain, FindingKind, Findings, Location, Place, Places, Severity, Table};
use crate::net::Family;
use crate::rule::{ChainIndex, Counter, Rule, RuleIndex, Target, NO_RULE};
use crate::text::{trim, Words};

/// What happens at the end of a built-in chain.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Policy {
    Accept,
    Drop,
    /// A user-defined chain, or a policy that is not documented.
    None,
}

#[derive(Clone, Copy)]
pub(crate) struct ChainEntry<'a> {
    name: &'a [u8],
    pub(crate) policy: Policy,
    pub(crate) line: u32,
    /// First and last rule.
    pub(crate) first: RuleIndex,
    last: RuleIndex,
    /// Rules of this chain did not fit.
    pub(crate) cut: bool,
    /// Every packet that enters is accepted or dropped.
    pub(crate) decides: bool,
    /// Built-in chains that lead here, one bit each.
    pub(crate) reached_from: u8,
}

/// Chains and rules of one table, in the order of the text.
pub(crate) struct Model<'a, const C: usize, const R: usize> {
    chains: [ChainEntry<'a>; C],
    chain_count: usize,
    rules: [Rule<'a>; R],
    rule_count: usize,
}

impl<'a, const C: usize, const R: usize> Model<'a, C, R> {
    const fn new() -> Self {
        let chain = ChainEntry {
            name: &[],
            policy: Policy::None,
            line: 0,
            first: NO_RULE,
            last: NO_RULE,
            cut: false,
            decides: false,
            reached_from: 0,
        };
        Self {
            chains: [chain; C],
            chain_count: 0,
            rules: [Rule::new(0, 0, Counter::Absent); R],
            rule_count: 0,
        }
    }

    pub(crate) fn chains(&self) -> &[ChainEntry<'a>] {
        self.chains.get(..self.chain_count).unwrap_or_default()
    }

    pub(crate) fn rules(&self) -> &[Rule<'a>] {
        self.rules.get(..self.rule_count).unwrap_or_default()
    }

    pub(crate) fn chain(&self, index: ChainIndex) -> Option<&ChainEntry<'a>> {
        self.chains().get(usize::from(index))
    }

    pub(crate) fn chain_mut(&mut self, index: ChainIndex) -> Option<&mut ChainEntry<'a>> {
        self.chains.get_mut(usize::from(index))
    }

    /// `None` for [`NO_RULE`].
    pub(crate) fn rule(&self, index: RuleIndex) -> Option<&Rule<'a>> {
        self.rules().get(usize::from(index))
    }

    pub(crate) fn rule_mut(&mut self, index: RuleIndex) -> Option<&mut Rule<'a>> {
        self.rules.get_mut(usize::from(index))
    }

    pub(crate) fn find(&self, name: &[u8]) -> Option<ChainIndex> {
        let position = self.chains().iter().position(|chain| chain.name == name)?;
        ChainIndex::try_from(position).ok()
    }

    pub(crate) fn built_in(&self, chain: Chain) -> Option<ChainIndex> {
        let name: &[u8] = match chain {
            Chain::Input => b"INPUT",
            Chain::Forward => b"FORWARD",
            Chain::Output => b"OUTPUT",
        };
        self.find(name)
    }

    pub(crate) fn place_of(&self, rule: &Rule<'_>) -> Place {
        Place {
            chain: rule.chain,
            line: rule.line,
        }
    }

    /// Whether the chain of the rule can be reached from a built-in chain that was
    /// marked with one of these bits.
    pub(crate) fn is_reached(&self, rule: &Rule<'_>, bits: u8) -> bool {
        self.chain(rule.chain)
            .is_some_and(|chain| chain.reached_from & bits != 0)
    }

    /// Marks all chains that packets of the chain `start` can get to.
    pub(crate) fn mark_reached(&mut self, start: ChainIndex, bit: u8) {
        if let Some(chain) = self.chain_mut(start) {
            chain.reached_from |= bit;
        }
        // Each round but the last marks at least one chain.
        for _ in 0..self.chain_count {
            let mut changed = false;
            for index in 0..self.rule_count {
                let Some(rule) = self.rules.get(index).copied() else {
                    break;
                };
                let (Target::Jump(to) | Target::Goto(to)) = rule.target else {
                    continue;
                };
                if !self.is_reached(&rule, bit) {
                    continue;
                }
                if let Some(chain) = self.chain_mut(to) {
                    changed |= chain.reached_from & bit == 0;
                    chain.reached_from |= bit;
                }
            }
            if !changed {
                break;
            }
        }
    }

    /// Adds a chain. `false` if there is no room.
    fn add_chain(&mut self, name: &'a [u8], policy: Policy, line: u32) -> bool {
        // The last index is kept free, so that indexes fit `ChainIndex`.
        if self.chain_count >= usize::from(ChainIndex::MAX) {
            return false;
        }
        let Some(slot) = self.chains.get_mut(self.chain_count) else {
            return false;
        };
        slot.name = name;
        slot.policy = policy;
        slot.line = line;
        self.chain_count += 1;
        true
    }

    /// Adds a rule at the end of its chain. `false` if there is no room.
    fn add_rule(&mut self, rule: Rule<'a>) -> bool {
        let index = RuleIndex::try_from(self.rule_count).unwrap_or(NO_RULE);
        let slot = if index == NO_RULE {
            None
        } else {
            self.rules.get_mut(usize::from(index))
        };
        let Some(chain) = self.chains.get_mut(usize::from(rule.chain)) else {
            return false;
        };
        let Some(slot) = slot else {
            chain.cut = true;
            return false;
        };
        *slot = rule;
        let last = mem::replace(&mut chain.last, index);
        if last == NO_RULE {
            chain.first = index;
        } else if let Some(last) = self.rules.get_mut(usize::from(last)) {
            last.next = index;
        }
        self.rule_count += 1;
        true
    }
}

/// The table that a pass over the text reads.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wanted {
    Filter,
    Nat,
}

/// Where the reader is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Position {
    /// Before a table or after `COMMIT`.
    Outside,
    Wanted,
    /// In a table that this pass does not read.
    Skipped,
    /// In a table that is never evaluated and not reported yet, and its line.
    Ignored(Table, u32),
}

struct Reader<'m, 'a, const C: usize, const R: usize, const F: usize> {
    model: &'m mut Model<'a, C, R>,
    findings: &'m mut Findings<F>,
    family: Family,
    wanted: Wanted,
    position: Position,
    /// The wanted table was there.
    found: bool,
    /// Line of the latest table.
    table_line: u32,
    /// First line that names the nf_tables backend.
    nft_backend: Option<Location>,
    unreadable: Places,
    chains_full: Places,
    rules_full: Places,
}

/// Reads the wanted table. `None` if the text has none, or belongs to the other IP
/// version.
///
/// The pass for [`Wanted::Filter`] also reports what concerns the text as a whole.
pub(crate) fn read<'a, const C: usize, const R: usize, const F: usize>(
    text: &'a [u8],
    family: Family,
    wanted: Wanted,
    findings: &mut Findings<F>,
) -> Option<Model<'a, C, R>> {
    let mut model = Model::new();
    let mut reader = Reader {
        model: &mut model,
        findings,
        family,
        wanted,
        position: Position::Outside,
        found: false,
        table_line: 0,
        nft_backend: None,
        unreadable: Places::NONE,
        chains_full: Places::NONE,
        rules_full: Places::NONE,
    };
    let mut number = 0u32;
    for line in text.split(|byte| *byte == b'\n') {
        number = number.saturating_add(1);
        if !reader.line(trim(line), number) {
            return None;
        }
    }
    let found = reader.finish();
    found.then_some(model)
}

impl<'a, const C: usize, const R: usize, const F: usize> Reader<'_, 'a, C, R, F> {
    fn here(&self, line: u32) -> Location {
        Location::line_of(self.family, line)
    }

    fn is_filter_pass(&self) -> bool {
        self.wanted == Wanted::Filter
    }

    /// Reads one line. `false` if the rest must not be read.
    fn line(&mut self, line: &'a [u8], number: u32) -> bool {
        match line {
            [] => {}
            [b'#', note @ ..] => return self.note(trim(note), number),
            [b'*', name @ ..] => self.table(name, number),
            b"COMMIT" => {
                if self.position == Position::Outside {
                    self.unreadable_line(number);
                }
                self.position = Position::Outside;
            }
            _ => match self.position {
                Position::Wanted => self.content(line, number),
                Position::Skipped => {}
                Position::Outside => self.unreadable_line(number),
                Position::Ignored(table, first) => {
                    // A table that accepts everything cannot matter.
                    let policy = line.strip_prefix(b":").map(policy);
                    if policy.is_none() || policy == Some(Policy::Drop) {
                        let kind = FindingKind::TableIgnored(table);
                        let here = self.here(first);
                        self.findings.report(Severity::Info, kind, here);
                        self.position = Position::Skipped;
                    }
                }
            },
        }
        true
    }

    fn unreadable_line(&mut self, number: u32) {
        // Lines outside a table are reported in one pass only.
        if self.position == Position::Wanted || self.is_filter_pass() {
            let here = self.here(number);
            self.unreadable.add(here);
        }
    }

    /// A line that begins with `#`. `false` for a text of the other IP version.
    fn note(&mut self, note: &[u8], number: u32) -> bool {
        let is_other = match self.family {
            Family::V4 => note.starts_with(b"Generated by ip6tables"),
            Family::V6 => note.starts_with(b"Generated by iptables"),
        };
        if !self.is_filter_pass() {
            return !is_other;
        }
        let here = self.here(number);
        if is_other {
            self.findings
                .report(Severity::High, FindingKind::WrongFamily, here);
            return false;
        }
        if note.starts_with(b"Generated by") && contains(note, b"(nf_tables)") {
            // Written before every table.
            self.nft_backend.get_or_insert(here);
        } else if contains(note, b"tables-legacy tables present") {
            self.findings
                .report(Severity::High, FindingKind::LegacyTables, here);
        } else if note.starts_with(b"Table ") && contains(note, b"is incompatible") {
            self.findings
                .report(Severity::High, FindingKind::NftTables, here);
        }
        true
    }

    /// A line that begins with `*`.
    fn table(&mut self, name: &[u8], number: u32) {
        self.check_committed();
        self.table_line = number;
        let wanted = match name {
            b"filter" => Some(Wanted::Filter),
            b"nat" => Some(Wanted::Nat),
            _ => None,
        };
        self.position = if wanted == Some(self.wanted) {
            if self.found {
                let here = self.here(number);
                self.findings
                    .report(Severity::High, FindingKind::TableRepeated, here);
                Position::Skipped
            } else {
                self.found = true;
                Position::Wanted
            }
        } else if wanted.is_some() || !self.is_filter_pass() {
            Position::Skipped
        } else {
            let table = match name {
                b"raw" => Table::Raw,
                b"mangle" => Table::Mangle,
                b"security" => Table::Security,
                _ => Table::Other,
            };
            Position::Ignored(table, number)
        };
    }

    /// Called where the table before has to be closed. The pass for `filter` does
    /// this for all tables.
    fn check_committed(&mut self) {
        if self.is_filter_pass() && self.position != Position::Outside {
            let here = self.here(self.table_line);
            self.findings
                .report(Severity::High, FindingKind::NotCommitted, here);
        }
    }

    /// A line of the wanted table.
    fn content(&mut self, line: &'a [u8], number: u32) {
        let here = self.here(number);
        if let Some(declaration) = line.strip_prefix(b":") {
            let name = Words::new(declaration).argument().unwrap_or_default();
            if name.is_empty() || self.model.find(name).is_some() {
                self.unreadable.add(here);
            } else if !self.model.add_chain(name, policy(declaration), number) {
                self.chains_full.add(here);
            }
            return;
        }
        let (counter, line) = counter(line);
        let mut words = Words::new(line);
        let command = words.argument().unwrap_or_default();
        let name = words.argument().unwrap_or_default();
        let chain = match command {
            b"-A" | b"--append" => self.model.find(name),
            _ => None,
        };
        let Some(chain) = chain else {
            self.unreadable.add(here);
            return;
        };
        let mut rule = Rule::new(number, chain, counter);
        let model = &*self.model;
        rule.read(&mut words, self.family, |name| model.find(name));
        if !self.model.add_rule(rule) {
            self.rules_full.add(here);
        }
    }

    /// Reports what was collected. Returns whether the table was found.
    fn finish(mut self) -> bool {
        self.check_committed();
        if let Some(here) = self.nft_backend {
            self.findings
                .report(Severity::Info, FindingKind::NftBackend, here);
        }
        let high = Severity::High;
        self.unreadable
            .report(high, FindingKind::LineUnreadable, self.findings);
        self.chains_full
            .report(high, FindingKind::TooManyChains, self.findings);
        self.rules_full
            .report(high, FindingKind::TooManyRules, self.findings);
        if !self.found && self.is_filter_pass() {
            let text = Location::text(self.family);
            self.findings.report(high, FindingKind::FilterMissing, text);
        }
        self.found
    }
}

/// Policy in a line such as `INPUT DROP [0:0]`, without the colon.
fn policy(declaration: &[u8]) -> Policy {
    let mut words = Words::new(declaration);
    words.next();
    match words.argument() {
        Some(b"ACCEPT") => Policy::Accept,
        Some(b"DROP") => Policy::Drop,
        _ => Policy::None,
    }
}

/// Splits off `[packets:bytes]`.
fn counter(line: &[u8]) -> (Counter, &[u8]) {
    let parts = line.strip_prefix(b"[").and_then(|rest| {
        let end = rest.iter().position(|byte| *byte == b']')?;
        let (counters, rest) = rest.split_at_checked(end)?;
        let packets = counters.split(|byte| *byte == b':').next()?;
        Some((packets, rest.strip_prefix(b"]")?))
    });
    match parts {
        Some((packets, rest)) if packets.iter().all(|byte| *byte == b'0') => (Counter::Zero, rest),
        Some((_, rest)) => (Counter::Used, rest),
        None => (Counter::Absent, line),
    }
}

fn contains(text: &[u8], part: &[u8]) -> bool {
    text.windows(part.len()).any(|window| window == part)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_and_policies() {
        assert!(counter(b"[0:0] -A INPUT") == (Counter::Zero, &b" -A INPUT"[..]));
        assert!(counter(b"[10:840] -A INPUT") == (Counter::Used, &b" -A INPUT"[..]));
        assert!(counter(b"-A INPUT") == (Counter::Absent, &b"-A INPUT"[..]));
        assert!(counter(b"[0:0 -A INPUT").0 == Counter::Absent);
        assert!(policy(b"INPUT DROP [0:0]") == Policy::Drop);
        assert!(policy(b"INPUT ACCEPT") == Policy::Accept);
        assert!(policy(b"sub - [0:0]") == Policy::None);
        assert!(policy(b"INPUT") == Policy::None);
    }

    #[test]
    fn chains_link_their_own_rules() {
        let text = b"*filter\n:INPUT DROP [0:0]\n:a - [0:0]\n-A INPUT -j a\n-A a -j DROP\n\
            -A INPUT -j ACCEPT\nCOMMIT\n";
        let mut findings = Findings::<4>::new();
        let model = read::<2, 3, 4>(text, Family::V4, Wanted::Filter, &mut findings).unwrap();
        assert!(findings.is_empty());
        let input = model.chain(model.built_in(Chain::Input).unwrap()).unwrap();
        let first = model.rule(input.first).unwrap();
        let second = model.rule(first.next).unwrap();
        assert_eq!((first.line, second.line, second.next), (4, 6, NO_RULE));
        assert!(first.target == Target::Jump(1));
        let sub = model.chain(1).unwrap();
        assert_eq!(model.rule(sub.first).map(|rule| rule.line), Some(5));
    }

    #[test]
    fn reached_chains() {
        // c -> b -> a, declared in the unfavourable order.
        let text = b"*filter\n:INPUT DROP [0:0]\n:a - [0:0]\n:b - [0:0]\n:c - [0:0]\n\
            :d - [0:0]\n-A b -j a\n-A c -g b\n-A INPUT -j c\n-A d -j a\nCOMMIT\n";
        let mut findings = Findings::<4>::new();
        let mut model = read::<8, 8, 4>(text, Family::V4, Wanted::Filter, &mut findings).unwrap();
        model.mark_reached(0, 1);
        let mut reached = [0; 5];
        for (slot, chain) in reached.iter_mut().zip(model.chains()) {
            *slot = chain.reached_from;
        }
        assert_eq!(reached, [1, 1, 1, 1, 0]);
    }
}
