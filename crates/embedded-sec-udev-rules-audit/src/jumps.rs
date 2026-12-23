//! `GOTO` and `LABEL`: which devices reach a rule.

use crate::device::Scope;
use crate::lines::{next_rule, Buffer, Pieces};
use crate::rule::{self, Key, Rule};

/// How many labels of a text are evaluated.
const MAX_LABELS: usize = 64;

/// How many jumps can be on their way at the same time.
const MAX_JUMPS: usize = 32;

/// The labels of a text.
pub(crate) struct Labels {
    /// The hash of the name and the number of the rule.
    items: [Option<(u64, u32)>; MAX_LABELS],
    len: usize,
    /// The line of the first label that did not fit.
    pub(crate) overflow: Option<u32>,
}

impl Labels {
    pub(crate) fn read(text: &[u8]) -> Self {
        let mut labels = Self {
            items: [None; MAX_LABELS],
            len: 0,
            overflow: None,
        };
        let mut pieces = Pieces::new(text);
        let mut buffer = Buffer::new();
        let mut number = 0u32;
        while let Some(found) = next_rule(&mut pieces, &mut buffer) {
            number = number.saturating_add(1);
            if found.too_long || found.unfinished {
                continue;
            }
            let text = buffer.text();
            let rule = rule::read(text, |_, _| {});
            if rule.is_ignored {
                continue;
            }
            for name in rule.values(Key::Label, text) {
                match labels.items.get_mut(labels.len) {
                    Some(place) => {
                        *place = Some((hash(name), number));
                        labels.len = labels.len.saturating_add(1);
                    }
                    None => labels.overflow = labels.overflow.or(Some(found.line)),
                }
            }
        }
        labels
    }

    /// The number of the next rule with this label.
    fn behind(&self, name: &[u8], number: u32) -> Option<u32> {
        let wanted = hash(name);
        self.items
            .iter()
            .flatten()
            .filter(|(hash, _)| *hash == wanted)
            .map(|(_, label)| *label)
            .find(|label| *label > number)
    }
}

/// FNV-1a.
fn hash(name: &[u8]) -> u64 {
    name.iter().fold(0xCBF2_9CE4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01B3)
    })
}

/// A jump from the rule `start` to the rule `end`.
#[derive(Clone, Copy)]
struct Jump {
    start: u32,
    end: u32,
    /// What is left for the rules between.
    left: Scope,
    /// What jumps.
    taken: Scope,
    /// The line of a `GOTO` without a condition.
    always: Option<u32>,
    is_reported: bool,
}

/// What became of a `GOTO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// There is none, or it works.
    Fine,
    LabelMissing,
    TooMany,
}

/// The jumps that began and have not ended.
pub(crate) struct Jumps {
    items: [Option<Jump>; MAX_JUMPS],
    /// Something did not fit, so no restriction is safe.
    is_off: bool,
}

impl Jumps {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; MAX_JUMPS],
            is_off: false,
        }
    }

    /// From here on, nothing counts as skipped.
    pub(crate) fn switch_off(&mut self) {
        self.is_off = true;
        self.items = [None; MAX_JUMPS];
    }

    /// Ends the jumps to this rule.
    ///
    /// Whoever arrives has also skipped the jumps that began on the way, so these no
    /// longer restrict anything. If the rule in front was always skipped, the arriving
    /// devices are the only ones.
    pub(crate) fn arrive(&mut self, number: u32) {
        let arriving = self
            .items
            .iter()
            .flatten()
            .copied()
            .filter(move |jump| jump.end <= number);
        let Some(earliest) = arriving.clone().map(|jump| jump.start).min() else {
            return;
        };
        let always = self
            .items
            .iter()
            .flatten()
            .copied()
            .filter(|jump| jump.end > number && jump.always.is_some())
            .min_by_key(|jump| jump.start);
        let restriction = always.and_then(|always| {
            let left = arriving
                .filter(|jump| jump.start < always.start)
                .map(|jump| jump.taken)
                .reduce(Scope::or)?;
            Some(Jump {
                start: number,
                left,
                always: None,
                ..always
            })
        });
        for item in &mut self.items {
            let Some(jump) = *item else {
                continue;
            };
            *item = if jump.end <= number {
                None
            } else if jump.start > earliest {
                // It still arrives somewhere, but no longer restricts.
                Some(Jump {
                    left: Scope::EVERYTHING,
                    always: None,
                    ..jump
                })
            } else {
                Some(jump)
            };
        }
        if let Some(jump) = restriction {
            // A jump has just ended, so there is room.
            let _ = self.push(jump);
        }
    }

    /// The devices that reach the rule.
    pub(crate) fn scope(&self) -> Scope {
        self.items
            .iter()
            .flatten()
            .fold(Scope::EVERYTHING, |scope, jump| scope.and(jump.left))
    }

    /// The line of a `GOTO` that always skips the rule. Returns it once.
    pub(crate) fn skipping_line(&mut self) -> Option<u32> {
        let jump = self
            .items
            .iter_mut()
            .flatten()
            .find(|jump| jump.always.is_some() && !jump.is_reported)?;
        jump.is_reported = true;
        jump.always
    }

    /// Follows the first `GOTO` of a rule that udev does not ignore.
    pub(crate) fn follow(
        &mut self,
        rule: &Rule,
        text: &[u8],
        labels: &Labels,
        number: u32,
        line: u32,
    ) -> Outcome {
        if rule.is_ignored || self.is_off {
            return Outcome::Fine;
        }
        if rule.is_cut {
            // Conditions or the GOTO itself can be missing.
            self.switch_off();
            return Outcome::Fine;
        }
        let Some(name) = rule.values(Key::Goto, text).next() else {
            return Outcome::Fine;
        };
        let Some(end) = labels.behind(name, number) else {
            return Outcome::LabelMissing;
        };
        let conditions = rule.tokens().filter(|token| token.is_condition());
        let is_always = conditions.clone().next().is_none();
        let taken = conditions
            .clone()
            .fold(Scope::EVERYTHING, |scope, token| {
                scope.and(Scope::of(token, text))
            });
        let left = if is_always {
            Scope::EVERYTHING
        } else {
            Scope::behind_jump(conditions, text)
        };
        let is_kept = self.push(Jump {
            start: number,
            end,
            left,
            taken,
            always: is_always.then_some(line),
            is_reported: false,
        });
        if is_kept {
            Outcome::Fine
        } else {
            self.switch_off();
            Outcome::TooMany
        }
    }

    fn push(&mut self, jump: Jump) -> bool {
        match self.items.iter_mut().find(|item| item.is_none()) {
            Some(place) => {
                *place = Some(jump);
                true
            }
            None => false,
        }
    }
}
