//! Targets, operation kinds and matching rules.

use core::net::{Ipv4Addr, Ipv6Addr};

use crate::{BleAddress, DnsName, Ipv4Cidr, Ipv6Cidr, MacAddr, MacPrefix, Ssid};

/// Something an operation would be directed at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Target<'a> {
    /// IPv4 host.
    Ipv4(Ipv4Addr),
    /// IPv6 host. IPv4-mapped addresses (`::ffff:a.b.c.d`) are evaluated as
    /// their IPv4 address so they cannot bypass IPv4 deny rules.
    Ipv6(Ipv6Addr),
    /// Wired/Wi-Fi station MAC address.
    Mac(MacAddr),
    /// Bluetooth LE device.
    Ble(BleAddress),
    /// Wi-Fi access point BSSID.
    Bssid(MacAddr),
    /// Wi-Fi network name.
    Ssid(Ssid<'a>),
    /// DNS host name (no resolution is performed or implied).
    Dns(DnsName<'a>),
}

impl<'a> Target<'a> {
    /// Canonical form used for matching: IPv4-mapped IPv6 becomes IPv4.
    #[must_use]
    pub fn canonical(&self) -> Target<'a> {
        match *self {
            Target::Ipv6(a) => match a.to_ipv4_mapped() {
                Some(v4) => Target::Ipv4(v4),
                None => Target::Ipv6(a),
            },
            other => other,
        }
    }
}

/// Kinds of operation a defensive tool may perform. Default deny: an
/// operation is only allowed when explicitly granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum Operation {
    /// Receive-only observation (no transmission towards the target).
    PassiveObserve,
    /// A single, standard request/response (e.g. a DNS query, a GATT read).
    ActiveQuery,
    /// Probing a service for metadata (e.g. a TCP connect, a banner read).
    ServiceProbe,
    /// Broadcast/multicast discovery (e.g. mDNS, SSDP, BLE scan request).
    DiscoveryBroadcast,
    /// Reading configuration the operator is authorized to read.
    ConfigurationRead,
    /// Exporting collected data off the device.
    DataExport,
}

impl Operation {
    /// Number of operation kinds.
    pub const COUNT: usize = 6;

    /// All operation kinds.
    pub const ALL: [Self; Self::COUNT] = [
        Self::PassiveObserve,
        Self::ActiveQuery,
        Self::ServiceProbe,
        Self::DiscoveryBroadcast,
        Self::ConfigurationRead,
        Self::DataExport,
    ];

    /// Dense index `0..COUNT`.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::PassiveObserve => 0,
            Self::ActiveQuery => 1,
            Self::ServiceProbe => 2,
            Self::DiscoveryBroadcast => 3,
            Self::ConfigurationRead => 4,
            Self::DataExport => 5,
        }
    }

    /// Stable snake_case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PassiveObserve => "passive_observe",
            Self::ActiveQuery => "active_query",
            Self::ServiceProbe => "service_probe",
            Self::DiscoveryBroadcast => "discovery_broadcast",
            Self::ConfigurationRead => "configuration_read",
            Self::DataExport => "data_export",
        }
    }
}

/// A set of [`Operation`]s (bit set).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OperationSet(u16);

impl OperationSet {
    /// No operations.
    pub const EMPTY: Self = Self(0);
    /// Every operation kind.
    pub const ALL: Self = Self((1 << Operation::COUNT) - 1);

    /// A set with a single operation.
    #[must_use]
    pub const fn of(op: Operation) -> Self {
        Self(1 << op.index())
    }

    /// This set plus `op`.
    #[must_use]
    pub const fn with(self, op: Operation) -> Self {
        Self(self.0 | (1 << op.index()))
    }

    /// Union of two sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// `true` if `op` is in the set.
    #[must_use]
    pub const fn contains(self, op: Operation) -> bool {
        self.0 & (1 << op.index()) != 0
    }

    /// `true` if the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// What a rule matches. A matcher only matches targets of its own kind
/// (e.g. a BSSID rule never matches a `Target::Mac`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Matcher<'a> {
    /// IPv4 network.
    Ipv4(Ipv4Cidr),
    /// IPv6 network.
    Ipv6(Ipv6Cidr),
    /// MAC address prefix (OUI or exact).
    Mac(MacPrefix),
    /// Exact BLE address and type.
    Ble(BleAddress),
    /// BSSID prefix (OUI or exact).
    Bssid(MacPrefix),
    /// Exact SSID octets.
    Ssid(Ssid<'a>),
    /// Exact DNS name (case-insensitive).
    DnsExact(DnsName<'a>),
    /// DNS name and all its subdomains (label-aware, case-insensitive).
    DnsSuffix(DnsName<'a>),
}

impl Matcher<'_> {
    /// `true` if the (canonicalised) target matches.
    #[must_use]
    pub fn matches(&self, target: &Target<'_>) -> bool {
        match (self, target.canonical()) {
            (Matcher::Ipv4(c), Target::Ipv4(a)) => c.contains(a),
            (Matcher::Ipv6(c), Target::Ipv6(a)) => c.contains(a),
            (Matcher::Mac(p), Target::Mac(m)) => p.contains(m),
            (Matcher::Ble(b), Target::Ble(t)) => *b == t,
            (Matcher::Bssid(p), Target::Bssid(m)) => p.contains(m),
            (Matcher::Ssid(s), Target::Ssid(t)) => s.as_bytes() == t.as_bytes(),
            (Matcher::DnsExact(n), Target::Dns(t)) => *n == t,
            (Matcher::DnsSuffix(n), Target::Dns(t)) => t.is_within(n),
            _ => false,
        }
    }
}

/// A matcher plus the operations it covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetRule<'a> {
    /// What the rule matches.
    pub matcher: Matcher<'a>,
    /// Operations covered (for deny rules: the operations denied).
    pub ops: OperationSet,
}

impl<'a> TargetRule<'a> {
    /// A rule covering `ops`.
    #[must_use]
    pub const fn new(matcher: Matcher<'a>, ops: OperationSet) -> Self {
        Self { matcher, ops }
    }

    /// A rule covering every operation (typical for deny rules).
    #[must_use]
    pub const fn all_ops(matcher: Matcher<'a>) -> Self {
        Self {
            matcher,
            ops: OperationSet::ALL,
        }
    }

    /// `true` if the rule matches `target` and covers `op`.
    #[must_use]
    pub fn applies(&self, target: &Target<'_>, op: Operation) -> bool {
        self.ops.contains(op) && self.matcher.matches(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BleAddrKind;

    const LAA: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);

    #[test]
    fn operation_set() {
        assert!(OperationSet::EMPTY.is_empty());
        for op in Operation::ALL {
            assert!(OperationSet::ALL.contains(op));
            assert!(!OperationSet::EMPTY.contains(op));
            assert!(OperationSet::of(op).contains(op));
        }
        let s = OperationSet::of(Operation::PassiveObserve).with(Operation::ActiveQuery);
        assert!(s.contains(Operation::ActiveQuery));
        assert!(!s.contains(Operation::ServiceProbe));
        assert_eq!(
            s.union(OperationSet::of(Operation::ServiceProbe)),
            s.with(Operation::ServiceProbe)
        );
        for (i, op) in Operation::ALL.iter().enumerate() {
            assert_eq!(op.index(), i);
        }
    }

    #[test]
    fn kinds_do_not_cross_match() {
        let mac_rule = Matcher::Mac(MacPrefix::exact(LAA));
        let bssid_rule = Matcher::Bssid(MacPrefix::exact(LAA));
        assert!(mac_rule.matches(&Target::Mac(LAA)));
        assert!(!mac_rule.matches(&Target::Bssid(LAA)));
        assert!(bssid_rule.matches(&Target::Bssid(LAA)));
        assert!(!bssid_rule.matches(&Target::Mac(LAA)));
        let ble = Matcher::Ble(BleAddress::new(LAA, BleAddrKind::Random));
        assert!(ble.matches(&Target::Ble(BleAddress::new(LAA, BleAddrKind::Random))));
        assert!(!ble.matches(&Target::Ble(BleAddress::new(LAA, BleAddrKind::Public))));
        assert!(!ble.matches(&Target::Mac(LAA)));
    }

    #[test]
    fn ipv4_mapped_ipv6_is_treated_as_ipv4() {
        let rule = Matcher::Ipv4(Ipv4Cidr::parse("192.0.2.0/24").unwrap());
        let mapped: Ipv6Addr = "::ffff:192.0.2.5".parse().unwrap();
        assert!(rule.matches(&Target::Ipv6(mapped)));
        let v6_rule = Matcher::Ipv6(Ipv6Cidr::parse("::/0").unwrap());
        assert!(!v6_rule.matches(&Target::Ipv6(mapped)));
        assert!(v6_rule.matches(&Target::Ipv6("2001:db8::1".parse().unwrap())));
    }

    #[test]
    fn dns_and_ssid_matchers() {
        let exact = Matcher::DnsExact(DnsName::new("host.example.test").unwrap());
        let suffix = Matcher::DnsSuffix(DnsName::new("example.test").unwrap());
        let t = Target::Dns(DnsName::new("HOST.example.test.").unwrap());
        assert!(exact.matches(&t));
        assert!(suffix.matches(&t));
        let other = Target::Dns(DnsName::new("other.example.test").unwrap());
        assert!(!exact.matches(&other));
        assert!(suffix.matches(&other));

        let ssid = Matcher::Ssid(Ssid::new(b"lab-net").unwrap());
        assert!(ssid.matches(&Target::Ssid(Ssid::new(b"lab-net").unwrap())));
        assert!(!ssid.matches(&Target::Ssid(Ssid::new(b"LAB-NET").unwrap())));
    }

    #[test]
    fn rule_applies_requires_op() {
        let rule = TargetRule::new(
            Matcher::Mac(MacPrefix::oui([0x02, 0, 0])),
            OperationSet::of(Operation::PassiveObserve),
        );
        assert!(rule.applies(&Target::Mac(LAA), Operation::PassiveObserve));
        assert!(!rule.applies(&Target::Mac(LAA), Operation::ServiceProbe));
        assert!(TargetRule::all_ops(rule.matcher).applies(&Target::Mac(LAA), Operation::DataExport));
    }
}
