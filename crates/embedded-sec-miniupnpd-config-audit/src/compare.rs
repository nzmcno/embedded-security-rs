//! Finds out which rule decides which requests.
//!
//! The first rule that fits decides. So each rule takes its part of a block of
//! requests, and the rest goes on to the next rule. The rest of a block is cut into
//! blocks again: before and behind the ports of the rule, and one block for each
//! bit of its mask.

use crate::rules::{Block, Ports, Rule};

/// Comparisons of a block with a rule in one audit. 64 rules for single devices take
/// about 300 000.
const MAX_WORK: u32 = 1_000_000;

/// Blocks that wait. Cutting one block gives at most 36: two for each range of
/// ports, 32 for the mask.
const MAX_WAITING: usize = 128;

/// What is left of the limit.
pub(crate) struct Work {
    left: u32,
    /// Something was not compared.
    pub(crate) is_incomplete: bool,
}

impl Work {
    pub(crate) const fn new() -> Self {
        Self {
            left: MAX_WORK,
            is_incomplete: false,
        }
    }

    fn pay(&mut self) -> Option<()> {
        self.left = self.left.checked_sub(1)?;
        Some(())
    }
}

/// What to do with an `allow` that depends on a text. A `deny` with a text is
/// always left out, since the asking program can avoid the text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextRules {
    /// It fits, since the asking program can send the text.
    Fit,
    /// It is left out.
    Skip,
}

struct Waiting {
    /// Each block with the index of the first rule that it was not compared with.
    items: [(Block, usize); MAX_WAITING],
    len: usize,
}

impl Waiting {
    fn new(block: Block) -> Self {
        Self {
            items: [(block, 0); MAX_WAITING],
            len: 1,
        }
    }

    fn push(&mut self, block: Block, from: usize) -> Option<()> {
        *self.items.get_mut(self.len)? = (block, from);
        self.len += 1;
        Some(())
    }

    fn pop(&mut self) -> Option<(Block, usize)> {
        self.len = self.len.checked_sub(1)?;
        self.items.get(self.len).copied()
    }
}

/// Calls `visit` for each part of the block with the index of the rule that decides
/// it, or `None` if no rule does.
///
/// Returns whether all parts were visited. If not, this is also kept in `work`.
/// What was visited is right in any case.
pub(crate) fn decide(
    block: Block,
    rules: &[Rule],
    text_rules: TextRules,
    work: &mut Work,
    visit: &mut dyn FnMut(Block, Option<usize>),
) -> bool {
    let is_complete = try_decide(block, rules, text_rules, work, visit).is_some();
    work.is_incomplete |= !is_complete;
    is_complete
}

fn try_decide(
    block: Block,
    rules: &[Rule],
    text_rules: TextRules,
    work: &mut Work,
    visit: &mut dyn FnMut(Block, Option<usize>),
) -> Option<()> {
    let mut waiting = Waiting::new(block);
    while let Some((block, from)) = waiting.pop() {
        let mut found = None;
        for (index, rule) in rules.iter().enumerate().skip(from) {
            work.pay()?;
            let counts = !rule.has_text || (rule.is_allow && text_rules == TextRules::Fit);
            if counts && rule.block.overlaps(block) {
                found = Some((index, rule.block));
                break;
            }
        }
        match found {
            Some((index, by)) => {
                let common = cut(block, by, index + 1, &mut waiting)?;
                visit(common, Some(index));
            }
            None => visit(block, None),
        }
    }
    Some(())
}

/// Returns what two blocks have in common and keeps the rest of the first one. They
/// must overlap.
fn cut(mut block: Block, by: Block, from: usize, waiting: &mut Waiting) -> Option<Block> {
    let (outer, rests) = cut_ports(block.outer, by.outer);
    for outer in rests.into_iter().flatten() {
        waiting.push(Block { outer, ..block }, from)?;
    }
    block.outer = outer;

    let (inner, rests) = cut_ports(block.inner, by.inner);
    for inner in rests.into_iter().flatten() {
        waiting.push(Block { inner, ..block }, from)?;
    }
    block.inner = inner;

    // Each turn fixes one more bit, so there are at most 32.
    while let Some((same, other)) = block.net.split(by.net) {
        waiting.push(Block { net: other, ..block }, from)?;
        block.net = same;
    }
    Some(block)
}

/// The common ports, and those before and behind them.
fn cut_ports(ports: Ports, by: Ports) -> (Ports, [Option<Ports>; 2]) {
    let common = Ports {
        low: ports.low.max(by.low),
        high: ports.high.min(by.high),
    };
    let before = (ports.low < common.low).then(|| Ports {
        low: ports.low,
        high: common.low.saturating_sub(1),
    });
    let behind = (common.high < ports.high).then(|| Ports {
        low: common.high.saturating_add(1),
        high: ports.high,
    });
    (common, [before, behind])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Net;
    use crate::rules::{parse, Reading, RuleSet};
    use std::vec::Vec;

    fn set(rules: &[&str]) -> RuleSet {
        let mut set = RuleSet::new();
        for (index, rule) in rules.iter().enumerate() {
            let Some(parsed) = parse(rule.as_bytes(), 1, Reading::Current) else {
                panic!("rule {index} is valid");
            };
            set.push(parsed.rule);
        }
        set
    }

    /// The rules that decide something, in order. `None` comes first.
    fn deciding(rules: &[&str], text_rules: TextRules) -> Vec<Option<usize>> {
        let set = set(rules);
        let mut found = Vec::new();
        let is_complete = decide(
            Block::of(Net::ALL),
            set.as_slice(),
            text_rules,
            &mut Work::new(),
            &mut |_, index| found.push(index),
        );
        assert!(is_complete);
        found.sort_unstable();
        found.dedup();
        found
    }

    #[test]
    fn halves_together_cover_everything() {
        let rules = [
            "allow 0-65535 0.0.0.0/1 0-65535",
            "allow 0-65535 128.0.0.0/1 0-65535",
            "deny 0-65535 0.0.0.0/0 0-65535",
        ];
        assert_eq!(deciding(&rules, TextRules::Skip), [Some(0), Some(1)]);
    }

    #[test]
    fn a_gap_is_found() {
        let rules = [
            "deny 0-79 0.0.0.0/0 0-65535",
            "deny 81-65535 0.0.0.0/0 0-65535",
            "deny 80 0.0.0.0/0 2-65535",
        ];
        assert_eq!(
            deciding(&rules, TextRules::Skip),
            [None, Some(0), Some(1), Some(2)]
        );
    }

    #[test]
    fn rules_with_a_text() {
        let rules = [
            "allow 0-65535 0.0.0.0/0 0-65535 x",
            "deny 0-65535 0.0.0.0/0 0-65535 y",
            "deny 0-65535 0.0.0.0/0 0-65535",
        ];
        assert_eq!(deciding(&rules, TextRules::Skip), [Some(2)]);
        assert_eq!(deciding(&rules, TextRules::Fit), [Some(0)]);
    }

    #[test]
    fn parts_add_up() {
        // Every address with the last number 0 to 127, in a mask with a hole.
        let set = set(&["deny 1000-2000 0.0.0.0/0.0.0.128 80"]);
        let mut size = 0_u64;
        let mut parts = 0;
        let is_complete = decide(
            Block::of(Net::ALL),
            set.as_slice(),
            TextRules::Skip,
            &mut Work::new(),
            &mut |block, _| {
                let ports = |ports: Ports| u64::from(ports.high - ports.low) + 1;
                // In units of half of all addresses.
                let halves = 1_u64 << (block.net.open_bits() - 31);
                size += ports(block.outer) * ports(block.inner) * halves;
                parts += 1;
            },
        );
        assert!(is_complete);
        assert_eq!((size, parts), (2_u64 * 65535 * 65535, 6));
    }

    #[test]
    fn limit() {
        let set = set(&["deny 1 10.0.0.1 1"]);
        let mut work = Work {
            left: 0,
            is_incomplete: false,
        };
        let block = Block::of(Net::ALL);
        assert!(!decide(block, set.as_slice(), TextRules::Skip, &mut work, &mut |_, _| ()));
        assert!(work.is_incomplete);
    }
}
