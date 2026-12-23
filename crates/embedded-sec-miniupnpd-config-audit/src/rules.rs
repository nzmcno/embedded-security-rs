//! Reads `allow` and `deny` rules.

use crate::net::{self, Net};
use crate::text::{is_blank, trim_start};

/// Rules that are kept.
pub(crate) const MAX_RULES: usize = 64;

/// Ports from `low` to `high`, both included.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ports {
    pub(crate) low: u16,
    pub(crate) high: u16,
}

impl Ports {
    /// Port 0 cannot be opened.
    pub(crate) const ALL: Self = Self {
        low: 1,
        high: u16::MAX,
    };

    pub(crate) const fn overlaps(self, other: Self) -> bool {
        self.low <= other.high && other.low <= self.high
    }

    pub(crate) const fn is_inside(self, other: Self) -> bool {
        other.low <= self.low && self.high <= other.high
    }

    pub(crate) const fn has(self, port: u16) -> bool {
        self.low <= port && port <= self.high
    }
}

/// Requests for these outer ports, that lead to these addresses and inner ports.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Block {
    pub(crate) outer: Ports,
    pub(crate) net: Net,
    pub(crate) inner: Ports,
}

impl Block {
    /// Every port of these addresses.
    pub(crate) const fn of(net: Net) -> Self {
        Self {
            outer: Ports::ALL,
            net,
            inner: Ports::ALL,
        }
    }

    pub(crate) const fn overlaps(self, other: Self) -> bool {
        self.outer.overlaps(other.outer)
            && self.net.overlaps(other.net)
            && self.inner.overlaps(other.inner)
    }

    pub(crate) const fn is_inside(self, other: Self) -> bool {
        self.outer.is_inside(other.outer)
            && self.net.is_inside(other.net)
            && self.inner.is_inside(other.inner)
    }

    /// Without port 0. `None` if nothing else is left.
    pub(crate) const fn without_zero(self) -> Option<Self> {
        if self.outer.high == 0 || self.inner.high == 0 {
            return None;
        }
        Some(Self {
            outer: from_one(self.outer),
            net: self.net,
            inner: from_one(self.inner),
        })
    }
}

const fn from_one(ports: Ports) -> Ports {
    Ports {
        low: if ports.low == 0 { 1 } else { ports.low },
        high: ports.high,
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Rule {
    pub(crate) is_allow: bool,
    pub(crate) block: Block,
    /// Only for requests with a certain description, which the asking program
    /// chooses.
    pub(crate) has_text: bool,
    pub(crate) line: u32,
}

/// A rule and what is remarkable in its spelling.
pub(crate) struct Parsed {
    pub(crate) rule: Rule,
    /// No mask, although the address looks like that of a network.
    pub(crate) lacks_mask: bool,
    pub(crate) has_odd_mask: bool,
    /// The address has bits that the mask ignores.
    pub(crate) has_host_bits: bool,
    pub(crate) has_leading_zero: bool,
}

/// Reads a line that begins with `allow` or `deny`. `None` if the program does not
/// accept it.
pub(crate) fn parse(text: &[u8], line: u32) -> Option<Parsed> {
    let (is_allow, rest) = match text.strip_prefix(b"allow") {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix(b"deny")?),
    };
    let (outer, rest) = ports(blanks(rest)?)?;

    let (address, rest) = span(blanks(rest)?, is_of_address);
    let address = net::address(address)?;
    let (mask, rest) = match rest.strip_prefix(b"/") {
        Some(rest) => {
            let (mask, rest) = span(rest, is_of_address);
            (Some(net::mask(mask)?), rest)
        }
        None => (None, rest),
    };

    let (inner, rest) = ports(blanks(rest)?)?;
    let has_text = has_text(rest)?;

    let bits = mask.unwrap_or(u32::MAX);
    Some(Parsed {
        rule: Rule {
            is_allow,
            block: Block {
                outer,
                net: Net::new(address.value, bits),
                inner,
            },
            has_text,
            line,
        },
        lacks_mask: mask.is_none() && address.value & 0xFF == 0,
        has_odd_mask: !net::is_prefix(bits),
        has_host_bits: address.value & !bits != 0,
        has_leading_zero: address.has_leading_zero,
    })
}

const fn is_of_address(byte: u8) -> bool {
    byte.is_ascii_digit() || byte == b'.'
}

/// What follows the blanks. `None` if there is no blank.
fn blanks(text: &[u8]) -> Option<&[u8]> {
    match text {
        [first, ..] if is_blank(*first) => Some(trim_start(text)),
        _ => None,
    }
}

/// The bytes at the start that fit, and the rest.
fn span(text: &[u8], fits: fn(u8) -> bool) -> (&[u8], &[u8]) {
    let size = text.iter().take_while(|byte| fits(**byte)).count();
    // Not more than the text has.
    text.split_at(size)
}

/// One port or two with a `-` and no blanks.
fn ports(text: &[u8]) -> Option<(Ports, &[u8])> {
    let (low, rest) = port(text)?;
    let (high, rest) = match rest.strip_prefix(b"-") {
        Some(rest) => port(rest)?,
        None => (low, rest),
    };
    (low <= high).then_some((Ports { low, high }, rest))
}

fn port(text: &[u8]) -> Option<(u16, &[u8])> {
    let (digits, rest) = span(text, |byte| byte.is_ascii_digit());
    let mut port = 0_u16;
    if digits.is_empty() {
        return None;
    }
    for digit in digits {
        port = port
            .checked_mul(10)?
            .checked_add(u16::from(digit.saturating_sub(b'0')))?;
    }
    Some((port, rest))
}

/// Whether a text stands behind the inner ports. `None` if something is there that
/// does not belong to a rule.
fn has_text(rest: &[u8]) -> Option<bool> {
    let is_end = |rest: &[u8]| matches!(rest, [] | [b'#', ..]);
    if is_end(rest) {
        return Some(false);
    }
    let rest = blanks(rest)?;
    // Two quotes with nothing between them are no text.
    Some(!is_end(rest) && !rest.starts_with(b"\"\"") && !rest.starts_with(b"''"))
}

/// The rules that could be read, in their order.
pub(crate) struct RuleSet {
    rules: [Rule; MAX_RULES],
    len: usize,
    /// Rules that did not fit.
    pub(crate) extra: u32,
}

impl RuleSet {
    pub(crate) const fn new() -> Self {
        let filler = Rule {
            is_allow: false,
            block: Block::of(Net::ALL),
            has_text: false,
            line: 0,
        };
        Self {
            rules: [filler; MAX_RULES],
            len: 0,
            extra: 0,
        }
    }

    pub(crate) fn push(&mut self, rule: Rule) {
        if let Some(slot) = self.rules.get_mut(self.len) {
            *slot = rule;
            self.len += 1;
        } else {
            self.extra = self.extra.saturating_add(1);
        }
    }

    pub(crate) fn as_slice(&self) -> &[Rule] {
        self.rules.get(..self.len).unwrap_or(&[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Option<Parsed> {
        parse(text.as_bytes(), 1)
    }

    #[test]
    fn accepted() {
        let Some(parsed) = read("allow 1024-65535 192.168.1.0/24\t80 # web") else {
            panic!("rule is valid");
        };
        let block = parsed.rule.block;
        assert!(parsed.rule.is_allow && !parsed.rule.has_text);
        assert_eq!((block.outer.low, block.outer.high), (1024, 65535));
        assert_eq!((block.inner.low, block.inner.high), (80, 80));
        assert!(block.net == Net::new(0xC0A8_0100, 0xFFFF_FF00));
        assert!(!parsed.lacks_mask && !parsed.has_odd_mask && !parsed.has_host_bits);
        for text in [
            "deny 0-65535 0.0.0.0/0 0-65535",
            "deny  1  10.0.0.1/255.0.0.0  2#x",
            "allow 1 10.0.0.1 2 \"\"",
        ] {
            assert!(read(text).is_some_and(|parsed| !parsed.rule.has_text), "{text}");
        }
    }

    #[test]
    fn refused() {
        for text in [
            "allow",
            "allow1 10.0.0.1 2",
            "allow 1 - 2 10.0.0.1 2",
            "allow 2-1 10.0.0.1 2",
            "allow 65536 10.0.0.1 2",
            "allow 1 10.0.0/8 2",
            "allow 1 10.0.0.0/33 2",
            "allow 1 10.0.0.0/ 2",
            "allow 1 home 2",
            "allow 1 10.0.0.1",
            "allow 1 10.0.0.1 2x",
            "allow 1 ::1 2",
        ] {
            assert!(read(text).is_none(), "{text}");
        }
    }

    #[test]
    fn spelling() {
        assert!(read("deny 1 10.0.0.0 1").is_some_and(|parsed| parsed.lacks_mask));
        assert!(read("deny 1 10.0.0.5 1").is_some_and(|parsed| !parsed.lacks_mask));
        assert!(read("deny 1 10.0.0.5/8 1").is_some_and(|parsed| parsed.has_host_bits));
        assert!(read("deny 1 10.0.0.0/0.0.0.255 1").is_some_and(|parsed| parsed.has_odd_mask));
        assert!(read("deny 1 10.0.0.010 1").is_some_and(|parsed| parsed.has_leading_zero));
        assert!(read("allow 1 10.0.0.5 1 game").is_some_and(|parsed| parsed.rule.has_text));
        assert!(read("allow 1 10.0.0.5 1 \"\" x").is_some_and(|parsed| !parsed.rule.has_text));
    }

    #[test]
    fn port_zero() {
        let zero = |text| read(text).and_then(|parsed| parsed.rule.block.without_zero());
        assert!(zero("deny 0 0.0.0.0/0 0-65535").is_none());
        let all = Block::of(Net::ALL);
        assert!(zero("deny 0-65535 0.0.0.0/0 0-65535").is_some_and(|block| block == all));
    }

    #[test]
    fn full_set() {
        let mut set = RuleSet::new();
        let Some(parsed) = read("deny 1 10.0.0.1 1") else {
            panic!("rule is valid");
        };
        for _ in 0..=MAX_RULES {
            set.push(parsed.rule);
        }
        assert_eq!((set.as_slice().len(), set.extra), (MAX_RULES, 1));
    }
}
