//! Rule evaluation: best match, all matches, rule validation.

use crate::builtin::BUILTIN_RULES;
use crate::error::Error;
use crate::rule::{Confidence, Format, Rule};

/// Default number of leading bytes inspected (enough for UF2's end magic at
/// 508..512 and typical PE `e_lfanew` values).
pub const DEFAULT_MAX_INSPECT: usize = 1024;

/// Which table a matching rule came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleSource {
    /// A rule supplied with [`Identifier::with_rules`].
    Caller,
    /// A rule from [`BUILTIN_RULES`].
    Builtin,
}

/// A rule that matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Match {
    /// Format claimed by the leading bytes.
    pub format: Format,
    /// Confidence of the matching rule.
    pub confidence: Confidence,
    /// Table the rule came from.
    pub source: RuleSource,
    /// Index of the rule within its table.
    pub index: usize,
}

/// Outcome of [`Identifier::identify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Identification {
    /// The highest-confidence matching rule (first one on ties).
    Identified(Match),
    /// No rule matched. The data may still be a known format whose
    /// signature lies beyond the inspected bytes or is not in the tables.
    Unknown,
}

impl Identification {
    /// The match, if any.
    #[must_use]
    pub const fn matched(&self) -> Option<&Match> {
        match self {
            Self::Identified(m) => Some(m),
            Self::Unknown => None,
        }
    }

    /// The identified format, if any.
    #[must_use]
    pub const fn format(&self) -> Option<Format> {
        match self {
            Self::Identified(m) => Some(m.format),
            Self::Unknown => None,
        }
    }

    /// `true` when no rule matched.
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// Configurable identifier: caller rules (evaluated first), built-in rules
/// (on by default) and the inspection limit.
///
/// ```rust,ignore
/// const FW: &[Pattern<'static>] = &[Pattern::new(0, b"FWIMG1")];
/// const MINE: &[Rule<'static>] = &[Rule::new(Format::Custom(1), Confidence::High, FW)];
/// let id = Identifier::new().with_rules(MINE).with_max_inspect(256);
/// let result = id.identify(bytes);
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Identifier<'r> {
    extra: &'r [Rule<'r>],
    builtin: bool,
    max_inspect: usize,
}

impl<'r> Identifier<'r> {
    /// Built-in rules only, [`DEFAULT_MAX_INSPECT`] bytes.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            extra: &[],
            builtin: true,
            max_inspect: DEFAULT_MAX_INSPECT,
        }
    }

    /// Adds caller rules; they are evaluated before the built-in rules and so
    /// win confidence ties.
    #[must_use]
    pub const fn with_rules(self, rules: &'r [Rule<'r>]) -> Self {
        Self {
            extra: rules,
            builtin: self.builtin,
            max_inspect: self.max_inspect,
        }
    }

    /// Disables the built-in rules (caller rules only).
    #[must_use]
    pub const fn without_builtin(self) -> Self {
        Self {
            extra: self.extra,
            builtin: false,
            max_inspect: self.max_inspect,
        }
    }

    /// Sets how many leading bytes rules may look at. Patterns ending beyond
    /// this never match.
    #[must_use]
    pub const fn with_max_inspect(self, max_inspect: usize) -> Self {
        Self {
            extra: self.extra,
            builtin: self.builtin,
            max_inspect,
        }
    }

    /// The inspection limit in bytes.
    #[must_use]
    pub const fn max_inspect(&self) -> usize {
        self.max_inspect
    }

    /// Returns the highest-confidence match (first on ties) or
    /// [`Identification::Unknown`]. Never fails or panics on any input.
    ///
    /// Work is bounded by the rule tables: each pattern compares at most its
    /// own length; validators see at most `max_inspect` bytes.
    #[must_use]
    pub fn identify(&self, data: &[u8]) -> Identification {
        let mut best: Option<Match> = None;
        for m in self.matches(data) {
            if best.map_or(true, |b| m.confidence > b.confidence) {
                best = Some(m);
                if m.confidence == Confidence::High {
                    // Nothing can beat it; ties keep the first.
                    break;
                }
            }
        }
        match best {
            Some(m) => Identification::Identified(m),
            None => Identification::Unknown,
        }
    }

    /// Lazily yields every matching rule: caller rules first, then built-in
    /// rules, each in table order.
    #[must_use]
    pub fn matches<'d>(&self, data: &'d [u8]) -> Matches<'r, 'd> {
        let builtin: &'r [Rule<'r>] = if self.builtin { BUILTIN_RULES } else { &[] };
        Matches {
            extra: self.extra,
            builtin,
            window: data.get(..self.max_inspect).unwrap_or(data),
            next: 0,
        }
    }
}

impl Default for Identifier<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Iterator over matching rules, created by [`Identifier::matches`].
/// Yields at most `caller rules + built-in rules` items.
#[derive(Debug, Clone)]
pub struct Matches<'r, 'd> {
    extra: &'r [Rule<'r>],
    builtin: &'r [Rule<'r>],
    window: &'d [u8],
    next: usize,
}

impl Iterator for Matches<'_, '_> {
    type Item = Match;

    fn next(&mut self) -> Option<Match> {
        let total = self.extra.len().saturating_add(self.builtin.len());
        while self.next < total {
            let idx = self.next;
            self.next += 1;
            let (rule, source, index) = match idx.checked_sub(self.extra.len()) {
                None => (self.extra.get(idx), RuleSource::Caller, idx),
                Some(j) => (self.builtin.get(j), RuleSource::Builtin, j),
            };
            let Some(rule) = rule else {
                return None;
            };
            if rule.matches(self.window) {
                return Some(Match {
                    format: rule.format(),
                    confidence: rule.confidence(),
                    source,
                    index,
                });
            }
        }
        None
    }
}

/// Identifies `data` with the built-in rules and [`DEFAULT_MAX_INSPECT`].
#[must_use]
pub fn identify(data: &[u8]) -> Identification {
    Identifier::new().identify(data)
}

/// Checks a rule table for rules that can never match under `max_inspect`.
///
/// # Errors
///
/// The first problem found, with the index of the offending rule.
pub fn validate_rules(rules: &[Rule<'_>], max_inspect: usize) -> Result<(), Error> {
    for (rule, r) in rules.iter().enumerate() {
        if r.patterns().is_empty() {
            return Err(Error::NoPatterns { rule });
        }
        for p in r.patterns() {
            if p.bytes().is_empty() {
                return Err(Error::EmptyPattern { rule });
            }
            if let Some(mask) = p.mask() {
                if mask.len() != p.bytes().len() {
                    return Err(Error::MaskLengthMismatch { rule });
                }
            }
            match p.end() {
                Some(end) if end <= max_inspect => {}
                _ => return Err(Error::PatternBeyondLimit { rule }),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::Pattern;

    const CUSTOM_PATTERNS: &[Pattern<'static>] = &[Pattern::new(0, b"\x89PNG")];
    const CUSTOM: &[Rule<'static>] = &[Rule::new(Format::Custom(7), Confidence::High, CUSTOM_PATTERNS)];

    fn png() -> [u8; 16] {
        *b"\x89PNG\r\n\x1a\n\0\0\0\x0DIHDR"
    }

    #[test]
    fn builtin_png() {
        let id = identify(&png());
        assert_eq!(id.format(), Some(Format::Png));
        let m = id.matched().unwrap();
        assert_eq!(m.confidence, Confidence::High);
        assert_eq!(m.source, RuleSource::Builtin);
        assert_eq!(m.index, 0);
    }

    #[test]
    fn empty_input_is_unknown() {
        assert!(identify(&[]).is_unknown());
        assert_eq!(identify(&[]).matched(), None);
    }

    #[test]
    fn caller_rule_wins_tie() {
        let id = Identifier::new().with_rules(CUSTOM).identify(&png());
        assert_eq!(id.format(), Some(Format::Custom(7)));
        assert_eq!(id.matched().map(|m| m.source), Some(RuleSource::Caller));
    }

    #[test]
    fn without_builtin_only_caller_rules() {
        let id = Identifier::new().without_builtin();
        assert!(id.identify(b"GIF89a").is_unknown());
        assert_eq!(id.matches(&png()).count(), 0);
        let id = id.with_rules(CUSTOM);
        assert_eq!(id.matches(&png()).count(), 1);
    }

    #[test]
    fn matches_lists_low_and_high_for_pe() {
        let mut img = [0u8; 0x48];
        img[..2].copy_from_slice(b"MZ");
        img[0x3C] = 0x40;
        img[0x40..0x44].copy_from_slice(b"PE\0\0");
        let id = Identifier::new();
        let mut it = id.matches(&img);
        let first = it.next().unwrap();
        let second = it.next().unwrap();
        assert_eq!(it.next(), None);
        assert_eq!((first.format, first.confidence), (Format::Pe, Confidence::High));
        assert_eq!((second.format, second.confidence), (Format::MzExecutable, Confidence::Low));
        assert_eq!(id.identify(&img).format(), Some(Format::Pe));
    }

    #[test]
    fn max_inspect_bounds_matching() {
        let id = Identifier::new().with_max_inspect(4);
        // PNG needs 8 bytes.
        assert!(id.identify(&png()).is_unknown());
        assert_eq!(id.max_inspect(), 4);
        let zero = Identifier::new().with_max_inspect(0);
        assert!(zero.identify(&png()).is_unknown());
    }

    #[test]
    fn validate_rules_reports_problems() {
        const EMPTY_BYTES: &[Pattern<'static>] = &[Pattern::new(0, b"")];
        const BAD_MASK: &[Pattern<'static>] = &[Pattern::masked(0, b"AB", b"\xFF")];
        const FAR: &[Pattern<'static>] = &[Pattern::new(100, b"A")];
        let rules = [
            Rule::new(Format::Custom(0), Confidence::Low, &[]),
            Rule::new(Format::Custom(1), Confidence::Low, EMPTY_BYTES),
            Rule::new(Format::Custom(2), Confidence::Low, BAD_MASK),
            Rule::new(Format::Custom(3), Confidence::Low, FAR),
        ];
        assert_eq!(validate_rules(&rules[..1], 64), Err(Error::NoPatterns { rule: 0 }));
        assert_eq!(validate_rules(&rules[1..2], 64), Err(Error::EmptyPattern { rule: 0 }));
        assert_eq!(validate_rules(&rules[2..3], 64), Err(Error::MaskLengthMismatch { rule: 0 }));
        assert_eq!(validate_rules(&rules[3..], 64), Err(Error::PatternBeyondLimit { rule: 0 }));
        assert_eq!(validate_rules(&rules[3..], 101), Ok(()));
        assert_eq!(validate_rules(&rules, 64), Err(Error::NoPatterns { rule: 0 }));
        assert_eq!(validate_rules(&[], 0), Ok(()));
    }
}
