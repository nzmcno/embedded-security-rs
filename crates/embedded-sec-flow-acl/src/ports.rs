//! Inclusive transport port ranges.

use core::fmt;

use crate::decimal;
use crate::relation::Relation;
use crate::Error;

/// An inclusive, non-empty port range `start..=end`.
///
/// An inverted range (`start > end`) cannot be constructed: it would match no
/// port, so a deny rule carrying one would silently never apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    /// `0..=65535`: no port constraint.
    pub const ANY: Self = Self {
        start: 0,
        end: u16::MAX,
    };

    /// The range `start..=end`.
    ///
    /// # Errors
    ///
    /// [`Error::PortRangeInverted`] if `start > end`.
    pub const fn new(start: u16, end: u16) -> Result<Self, Error> {
        if start > end {
            return Err(Error::PortRangeInverted);
        }
        Ok(Self { start, end })
    }

    /// Strictly parses `"any"`, `"22"` or `"1024-65535"`. Numbers are decimal
    /// without sign or leading zeros (`"0"` allowed).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPort`] or [`Error::PortRangeInverted`].
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text == "any" {
            return Ok(Self::ANY);
        }
        let (start, end) = text.split_once('-').unwrap_or((text, text));
        let start = decimal::parse_u16(start).ok_or(Error::InvalidPort)?;
        let end = decimal::parse_u16(end).ok_or(Error::InvalidPort)?;
        Self::new(start, end)
    }

    /// A single port.
    #[must_use]
    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    /// First port of the range.
    #[must_use]
    pub const fn start(&self) -> u16 {
        self.start
    }

    /// Last port of the range (inclusive).
    #[must_use]
    pub const fn end(&self) -> u16 {
        self.end
    }

    /// `true` for `0..=65535`.
    #[must_use]
    pub const fn is_any(&self) -> bool {
        self.start == 0 && self.end == u16::MAX
    }

    /// `true` if `port` is inside the range.
    #[must_use]
    pub const fn contains(&self, port: u16) -> bool {
        self.start <= port && port <= self.end
    }

    /// Set relation of this range to `other`.
    #[must_use]
    pub const fn relation(&self, other: &Self) -> Relation {
        if self.end < other.start || other.end < self.start {
            Relation::Disjoint
        } else if self.start == other.start && self.end == other.end {
            Relation::Equal
        } else if other.start <= self.start && self.end <= other.end {
            Relation::Subset
        } else if self.start <= other.start && other.end <= self.end {
            Relation::Superset
        } else {
            Relation::Overlap
        }
    }
}

impl Default for PortRange {
    fn default() -> Self {
        Self::ANY
    }
}

impl fmt::Display for PortRange {
    /// Text-grammar form: `any`, `22` or `1024-65535`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_any() {
            f.write_str("any")
        } else if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    fn range(start: u16, end: u16) -> PortRange {
        PortRange::new(start, end).unwrap()
    }

    #[test]
    fn edges() {
        assert!(PortRange::ANY.contains(0));
        assert!(PortRange::ANY.contains(65535));
        assert!(PortRange::single(0).contains(0));
        assert!(!PortRange::single(0).contains(1));
        assert!(PortRange::single(65535).contains(65535));
        assert!(!PortRange::single(65535).contains(65534));
        let r = range(1, 65534);
        assert!(!r.contains(0) && r.contains(1) && r.contains(65534) && !r.contains(65535));
        assert!(!r.is_any());
        assert!(!range(0, 65534).is_any());
        assert!(!range(1, 65535).is_any());
        assert_eq!(range(0, 65535), PortRange::ANY);
    }

    #[test]
    fn inverted_is_rejected() {
        assert_eq!(PortRange::new(100, 50), Err(Error::PortRangeInverted));
        assert_eq!(PortRange::new(1, 0), Err(Error::PortRangeInverted));
        assert_eq!(PortRange::new(65535, 65534), Err(Error::PortRangeInverted));
        assert_eq!(PortRange::new(7, 7), Ok(PortRange::single(7)));
    }

    #[test]
    fn relations() {
        let a = range(10, 20);
        assert_eq!(a.relation(&a), Relation::Equal);
        assert_eq!(range(12, 15).relation(&a), Relation::Subset);
        assert_eq!(range(10, 15).relation(&a), Relation::Subset);
        assert_eq!(a.relation(&range(15, 20)), Relation::Superset);
        assert_eq!(a.relation(&range(15, 25)), Relation::Overlap);
        assert_eq!(a.relation(&range(20, 25)), Relation::Overlap);
        assert_eq!(a.relation(&range(21, 25)), Relation::Disjoint);
        assert_eq!(range(0, 9).relation(&a), Relation::Disjoint);
        assert_eq!(PortRange::ANY.relation(&a), Relation::Superset);
    }

    #[test]
    fn parse() {
        assert_eq!(PortRange::parse("any"), Ok(PortRange::ANY));
        assert_eq!(PortRange::parse("0"), Ok(PortRange::single(0)));
        assert_eq!(PortRange::parse("65535"), Ok(PortRange::single(65535)));
        assert_eq!(PortRange::parse("0-65535"), Ok(PortRange::ANY));
        assert_eq!(PortRange::parse("100-50"), Err(Error::PortRangeInverted));
        for bad in ["", "-", "65536", "22-", "-22", "1-2-3", "022", "+22", "ssh", "ANY", "1 - 2"] {
            assert_eq!(PortRange::parse(bad), Err(Error::InvalidPort), "{bad:?}");
        }
    }

    #[test]
    fn display() {
        assert_eq!(PortRange::ANY.to_string(), "any");
        assert_eq!(PortRange::single(22).to_string(), "22");
        assert_eq!(PortRange::single(0).to_string(), "0");
        assert_eq!(range(1024, 65535).to_string(), "1024-65535");
        assert_eq!(range(0, 65534).to_string(), "0-65534");
    }
}
