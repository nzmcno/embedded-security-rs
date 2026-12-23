//! IP version, protocols and ports of firewall rules.

use crate::document::{Entry, Value};
use crate::text::Text;

/// Port ranges that are kept for each rule.
const MAX_RANGES: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    Both,
    V4,
    V6,
}

impl Family {
    /// firewall4 looks for the digit only.
    pub(crate) fn read(text: Text<'_>) -> Option<Self> {
        if text.is("any") || text.is("all") || text.is("*") {
            Some(Self::Both)
        } else if text.is("inet") || text.contains(b'4') {
            Some(Self::V4)
        } else if text.contains(b'6') {
            Some(Self::V6)
        } else {
            None
        }
    }

    pub(crate) fn covers(self, other: Self) -> bool {
        self == Self::Both || self == other
    }
}

/// Protocols other than TCP and UDP that this crate knows by name, in lower case.
/// firewall4 hands over every other name to nftables as it is.
const NAMES: &[&str] = &[
    "icmp",
    "icmpv6",
    "ipv6-icmp",
    "igmp",
    "esp",
    "ah",
    "gre",
    "sctp",
    "dccp",
    "udplite",
    "ospf",
    "pim",
    "vrrp",
    "eigrp",
    "l2tp",
    "ipcomp",
    "ipencap",
    "ipip",
    "ipv6",
    "rsvp",
    "hip",
];

fn is_known(name: Text<'_>) -> bool {
    let has_leading_zero = name.len() > 1 && name.bytes().next() == Some(b'0');
    let is_number = !has_leading_zero && name.number().is_some_and(|number| number <= 255);
    is_number || NAMES.iter().any(|other| name.is_ignoring_case(other))
}

/// The protocols of a rule.
#[derive(Clone, Copy, Default)]
pub(crate) struct Protocols {
    all: bool,
    /// Listed, or left out if `negated`. The same for `udp`.
    tcp: bool,
    udp: bool,
    other: bool,
    /// Everything except the listed ones.
    negated: bool,
    plain: bool,
    invalid: bool,
    /// A name that is not known, or a `!` without effect.
    unclear: bool,
}

/// The protocols that have ports.
#[derive(Clone, Copy)]
pub(crate) struct WithPorts {
    pub(crate) tcp: bool,
}

impl Protocols {
    /// Reads `proto`. Missing means TCP and UDP.
    pub(crate) fn read<const N: usize>(entry: &Entry<'_, '_, N>) -> Self {
        let mut protocols = Self::default();
        entry.elements("proto", &mut |text| protocols.add(text));
        protocols.finish()
    }

    /// The same for a redirect, where firewall4 does not look at the `!`.
    pub(crate) fn read_redirect<const N: usize>(entry: &Entry<'_, '_, N>) -> Self {
        let mut protocols = Self::default();
        entry.elements("proto", &mut |text| {
            let (inverted, name) = text.inverted();
            protocols.unclear |= inverted;
            protocols.add_name(name, false);
        });
        protocols.finish()
    }

    fn finish(mut self) -> Self {
        if !self.plain && !self.negated && !self.invalid {
            self.add_ports(true, true);
        }
        // Negated and plain ones cannot be mixed, and not all can be negated.
        self.invalid |= self.negated && (self.plain || self.all);
        self
    }

    fn add(&mut self, text: Text<'_>) {
        let (inverted, name) = text.inverted();
        self.add_name(name, inverted);
    }

    fn add_name(&mut self, name: Text<'_>, inverted: bool) {
        let is = |names: &[&str]| names.iter().any(|other| name.is_ignoring_case(other));
        if name.is_empty() {
            self.invalid = true;
            return;
        }
        if inverted {
            self.negated = true;
        } else {
            self.plain = true;
        }
        if is(&["all", "any", "*"]) {
            self.all = true;
        } else if is(&["tcpudp"]) {
            self.add_ports(true, true);
        } else if is(&["tcp", "6"]) {
            self.add_ports(true, false);
        } else if is(&["udp", "17"]) {
            self.add_ports(false, true);
        } else {
            self.other = true;
            self.unclear |= !is_known(name);
        }
    }

    fn add_ports(&mut self, tcp: bool, udp: bool) {
        self.tcp |= tcp;
        self.udp |= udp;
    }

    pub(crate) const fn is_valid(self) -> bool {
        !self.invalid
    }

    pub(crate) const fn is_negated(self) -> bool {
        self.negated
    }

    pub(crate) const fn is_unclear(self) -> bool {
        self.unclear
    }

    /// Whether ports have no meaning: `all`, or everything but a few.
    pub(crate) const fn is_all(self) -> bool {
        self.all || self.negated
    }

    /// `None` if neither TCP nor UDP can pass.
    pub(crate) const fn with_ports(self) -> Option<WithPorts> {
        let (tcp, udp) = if self.all {
            (true, true)
        } else if self.negated {
            (!self.tcp, !self.udp)
        } else {
            (self.tcp, self.udp)
        };
        if tcp {
            Some(WithPorts { tcp: true })
        } else if udp {
            Some(WithPorts { tcp: false })
        } else {
            None
        }
    }

    /// Whether every protocol of `other` is certainly here too.
    pub(crate) const fn covers(self, other: Self) -> bool {
        if self.all {
            return true;
        }
        !self.negated
            && !other.is_all()
            && !other.other
            && (self.tcp || !other.tcp)
            && (self.udp || !other.udp)
    }
}

#[derive(Clone, Copy)]
struct Range {
    first: u16,
    last: u16,
    /// Every port except these.
    inverted: bool,
}

impl Range {
    /// `80`, `80-90` or `80:90`, each with or without `!`.
    fn read(text: Text<'_>) -> Option<Self> {
        let (inverted, text) = text.inverted();
        let is_separator: fn(u8) -> bool = |byte| matches!(byte, b'-' | b':');
        let separators = text.bytes().filter(|byte| is_separator(*byte)).count();
        let mut parts = text.split(is_separator);
        let (first, last) = match (separators, parts.next(), parts.next()) {
            (0, Some(port), None) => (port, port),
            (1, Some(first), Some(last)) => (first, last),
            _ => return None,
        };
        let first = u16::try_from(first.number()?).ok()?;
        let last = u16::try_from(last.number()?).ok()?;
        (first <= last).then_some(Self {
            first,
            last,
            inverted,
        })
    }

    fn contains(self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }
}

/// The ports of a rule. With plain and inverted ranges, a port has to be in a
/// plain one and in none of the inverted ones.
#[derive(Clone, Copy)]
pub(crate) struct Ports {
    ranges: [Option<Range>; MAX_RANGES],
    len: usize,
    /// More ranges than places.
    incomplete: bool,
    /// There are plain ranges.
    plain: bool,
    /// There are inverted ranges.
    inverted: bool,
    invalid: bool,
    /// Sum of the plain ranges, including those that are not kept.
    count: u32,
}

impl Ports {
    const NONE: Self = Self {
        ranges: [None; MAX_RANGES],
        len: 0,
        incomplete: false,
        plain: false,
        inverted: false,
        invalid: false,
        count: 0,
    };

    /// Reads an option that may be a list.
    pub(crate) fn read<const N: usize>(entry: &Entry<'_, '_, N>, key: &str) -> Self {
        let mut ports = Self::NONE;
        entry.elements(key, &mut |text| ports.add(text));
        ports
    }

    /// Reads an option that takes one value.
    pub(crate) fn read_single<const N: usize>(entry: &Entry<'_, '_, N>, key: &str) -> Self {
        let mut ports = Self::NONE;
        match entry.value(key) {
            Value::Text(text) => ports.add(text),
            Value::List => ports.invalid = true,
            Value::Missing | Value::Empty => {}
        }
        ports
    }

    fn add(&mut self, text: Text<'_>) {
        let Some(range) = Range::read(text) else {
            self.invalid = true;
            return;
        };
        if range.inverted {
            self.inverted = true;
        } else {
            self.plain = true;
            let count = u32::from(range.last.saturating_sub(range.first)).saturating_add(1);
            self.count = self.count.saturating_add(count);
        }
        if let Some(slot) = self.ranges.get_mut(self.len) {
            *slot = Some(range);
            self.len += 1;
        } else {
            self.incomplete = true;
        }
    }

    pub(crate) const fn is_present(&self) -> bool {
        self.plain || self.inverted
    }

    pub(crate) const fn is_valid(&self) -> bool {
        !self.invalid
    }

    /// Number of ports, an upper limit.
    pub(crate) const fn count(&self) -> u32 {
        if self.plain {
            self.count
        } else {
            65_536
        }
    }

    fn ranges(&self, inverted: bool) -> impl Iterator<Item = Range> + '_ {
        self.ranges
            .iter()
            .flatten()
            .copied()
            .filter(move |range| range.inverted == inverted)
    }

    /// Whether the port may be among these. Certain unless ranges were left out.
    pub(crate) fn contains(&self, port: u16) -> bool {
        let is_in = !self.plain || self.ranges(false).any(|range| range.contains(port));
        let is_out = self.ranges(true).any(|range| range.contains(port));
        (is_in || self.incomplete) && !is_out
    }

    pub(crate) fn is_only(&self, port: u16) -> bool {
        self.plain && self.count == 1 && self.contains(port)
    }

    /// Whether every port of `other` is certainly here too.
    pub(crate) fn covers(&self, other: &Self) -> bool {
        if !self.is_present() {
            return true;
        }
        !self.inverted
            && other.plain
            && !other.incomplete
            && other.ranges(false).all(|part| {
                self.ranges(false)
                    .any(|range| range.contains(part.first) && range.contains(part.last))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(raw: &str) -> Text<'_> {
        Text::scan(raw.as_bytes()).text
    }

    fn ports(raw: &[&str]) -> Ports {
        let mut ports = Ports::NONE;
        for raw in raw {
            ports.add(text(raw));
        }
        ports
    }

    #[test]
    fn families() {
        let read = |raw: &'static str| Family::read(text(raw));
        assert!(read("ipv4") == Some(Family::V4) && read("inet") == Some(Family::V4));
        assert!(read("ipv6") == Some(Family::V6) && read("*") == Some(Family::Both));
        assert!(read("both").is_none());
        assert!(Family::Both.covers(Family::V6) && !Family::V4.covers(Family::Both));
    }

    #[test]
    fn ranges() {
        for (raw, valid) in [
            ("80", true),
            ("80-90", true),
            ("80:90", true),
            ("'! 80'", true),
            ("65535", true),
            ("65536", false),
            ("90-80", false),
            ("80-", false),
            ("-80", false),
            ("80-90-100", false),
            ("ssh", false),
            ("''", false),
        ] {
            assert_eq!(ports(&[raw]).is_valid(), valid, "{raw}");
        }
    }

    #[test]
    fn contained_ports() {
        let list = ports(&["22", "8000-8001"]);
        assert!(list.contains(22) && list.contains(8001) && !list.contains(80));
        assert_eq!(list.count(), 3);
        let inverted = ports(&["!22"]);
        assert!(!inverted.contains(22) && inverted.contains(80));
        assert_eq!(inverted.count(), 65_536);
        // The inverted part only narrows the plain one.
        let mixed = ports(&["20-30", "!22"]);
        assert!(!mixed.contains(22) && mixed.contains(23) && !mixed.contains(80));
        assert!(ports(&["68"]).is_only(68) && !ports(&["68", "69"]).is_only(68));
        // The ninth range is not kept, so every port may be open.
        let many = ports(&["1", "2", "3", "4", "5", "6", "7", "8", "9"]);
        assert!(many.contains(9) && many.contains(443));
        assert_eq!(many.count(), 9);
    }

    #[test]
    fn covered_ports() {
        let none = Ports::NONE;
        let web = ports(&["80-90", "443"]);
        assert!(none.covers(&web) && !web.covers(&none));
        assert!(web.covers(&ports(&["443", "81-82"])));
        assert!(!web.covers(&ports(&["79-80"])) && !web.covers(&ports(&["!80"])));
        assert!(!ports(&["!80"]).covers(&ports(&["81"])));
    }

    #[test]
    fn protocols() {
        let read = |names: &[&str]| {
            let mut protocols = Protocols::default();
            for name in names {
                protocols.add(text(name));
            }
            protocols
        };
        let tcp = read(&["TCP"]);
        assert!(tcp.with_ports().is_some_and(|ports| ports.tcp) && !tcp.is_all());
        assert!(read(&["17"]).with_ports().is_some_and(|ports| !ports.tcp));
        assert!(read(&["icmp", "esp"]).with_ports().is_none());
        assert!(read(&["all"]).covers(read(&["esp"])) && !tcp.covers(read(&["tcpudp"])));
        assert!(read(&["tcpudp"]).covers(tcp) && !tcp.covers(read(&["tcp", "esp"])));
        // Everything except TCP: the ports are still open for UDP.
        assert!(read(&["!tcp"]).is_all() && !read(&["!tcp"]).covers(tcp));
        assert!(read(&["!6"]).with_ports().is_some_and(|ports| !ports.tcp));
        assert!(read(&["!esp"]).with_ports().is_some_and(|ports| ports.tcp));
        assert!(read(&["!tcpudp"]).with_ports().is_none());
    }

    #[test]
    fn protocol_names() {
        for name in ["ICMP", "ipv6-icmp", "esp", "0", "47", "255"] {
            assert!(is_known(text(name)), "{name}");
        }
        for name in ["tcp,udp", "'tcp udp'", "06", "0x6", "256", "tpc", "''"] {
            assert!(!is_known(text(name)), "{name}");
        }
    }
}
