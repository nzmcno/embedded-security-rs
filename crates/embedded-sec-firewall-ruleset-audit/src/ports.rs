//! Lists of ports.

/// More entries than this are not read. iptables-extensions(8) allows 15 ports in
/// one list, and a range counts as two.
const MAX_ENTRIES: usize = 15;

/// Ports and port ranges as written in a rule. The text was checked when the value
/// was made, so reading it again finds only valid entries.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ports<'a>(&'a [u8]);

impl<'a> Ports<'a> {
    /// Reads `22`, `22,80,8000:8080`, `:1023` or `1024:`. Service names give
    /// `None`, because their number depends on the machine.
    pub(crate) fn parse(text: &'a [u8]) -> Option<Self> {
        let mut entries = 0;
        for entry in text.split(|byte| *byte == b',') {
            entries += 1;
            if entries > MAX_ENTRIES {
                return None;
            }
            range(entry, b':')?;
        }
        Some(Self(text))
    }

    fn ranges(&self) -> impl Iterator<Item = (u16, u16)> + 'a {
        self.0
            .split(|byte| *byte == b',')
            .filter_map(|entry| range(entry, b':'))
    }

    /// `true` for one range that leaves out nothing but port 0.
    pub(crate) fn is_any(&self) -> bool {
        self.ranges().any(|(low, high)| low <= 1 && high == u16::MAX)
    }

    pub(crate) fn contains(&self, port: u16) -> bool {
        self.ranges().any(|(low, high)| low <= port && port <= high)
    }

    /// `true` if this port is the only one.
    pub(crate) fn is_single(&self, port: u16) -> bool {
        self.ranges().all(|range| range == (port, port))
    }

    /// Every entry of `other` lies inside one entry of this list.
    pub(crate) fn covers(&self, other: &Self) -> bool {
        other
            .ranges()
            .all(|(low, high)| self.ranges().any(|(from, to)| from <= low && high <= to))
    }

    pub(crate) fn is_disjoint(&self, other: &Self) -> bool {
        other
            .ranges()
            .all(|(low, high)| self.ranges().all(|(from, to)| to < low || high < from))
    }
}

/// Reads one port or `low<separator>high`. A missing end is the lowest or highest
/// port, as iptables-extensions(8) says for tcp.
pub(crate) fn range(text: &[u8], separator: u8) -> Option<(u16, u16)> {
    let mut parts = text.splitn(2, |byte| *byte == separator);
    let first = parts.next()?;
    let Some(last) = parts.next() else {
        let port = number(first)?;
        return Some((port, port));
    };
    let low = if first.is_empty() { 0 } else { number(first)? };
    let high = if last.is_empty() {
        u16::MAX
    } else {
        number(last)?
    };
    (low <= high).then_some((low, high))
}

fn number(text: &[u8]) -> Option<u16> {
    if text.is_empty() || text.len() > 5 {
        return None;
    }
    text.iter().try_fold(0u16, |value, byte| {
        if !byte.is_ascii_digit() {
            return None;
        }
        value.checked_mul(10)?.checked_add(u16::from(*byte - b'0'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ports(text: &str) -> Ports<'_> {
        Ports::parse(text.as_bytes()).unwrap()
    }

    #[test]
    fn lists_and_ranges() {
        let list = ports("22,80,8000:8080");
        for (port, expected) in [(22, true), (79, false), (8000, true), (8080, true), (8081, false)]
        {
            assert_eq!(list.contains(port), expected, "{port}");
        }
        assert!(ports(":1023").contains(0) && !ports(":1023").contains(1024));
        assert!(ports("1024:").contains(65535) && !ports("1024:").contains(1023));
        assert!(ports("0:65535").is_any() && ports("1:65535").is_any() && ports(":").is_any());
        assert!(!ports("2:65535").is_any() && !ports("1:65534").is_any());
    }

    #[test]
    fn unreadable_lists() {
        for text in ["", ",", "22,", "ssh", "65536", "000022", "80:22", "1:2:3", "-1", "2 2"] {
            assert!(Ports::parse(text.as_bytes()).is_none(), "{text}");
        }
        assert!(Ports::parse(b"1,2,3,4,5,6,7,8,9,10,11,12,13,14,15").is_some());
        assert!(Ports::parse(b"1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16").is_none());
    }

    #[test]
    fn relations() {
        assert!(ports("1:100").covers(&ports("22,80")));
        assert!(!ports("22,80").covers(&ports("1:100")));
        assert!(ports("22").is_disjoint(&ports("23:80")));
        assert!(!ports("22,50").is_disjoint(&ports("23:80")));
        assert!(ports("67").is_single(67) && !ports("66:67").is_single(67));
    }
}
