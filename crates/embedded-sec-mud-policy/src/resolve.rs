//! Resolution of the abstractions that only the deployment can fill in.

use core::fmt;
use core::net::IpAddr;

use crate::network::Network;

/// A group of hosts that a MUD file names without giving addresses.
///
/// Match arms outside this crate need a wildcard; answer [`Membership::Unknown`] there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Class<'a> {
    /// `manufacturer`: Things whose own MUD URL has this authority (RFC 8520 section 4.1).
    Manufacturer(&'a str),
    /// `same-manufacturer`: Things whose MUD URL has the authority of the evaluated file
    /// (section 4.2).
    SameManufacturer {
        /// Authority of the evaluated file's MUD URL.
        authority: &'a str,
    },
    /// `model`: Things with exactly this MUD URL (section 4.4).
    Model(&'a str),
    /// `local-networks` (section 4.5). What is local is the administrator's decision; section
    /// 1.7 suggests the local subnet as default.
    LocalNetworks,
    /// `controller`: hosts registered for this URI (section 4.6). The well-known names are
    /// [`DNS_CONTROLLER`] and [`NTP_CONTROLLER`]. Never fetch the URI.
    Controller(&'a str),
    /// `my-controller`: controllers assigned to this MUD URL (section 4.7).
    MyController {
        /// The evaluated file's MUD URL.
        mud_url: &'a str,
    },
    /// `src-dnsname` or `dst-dnsname`: hosts this name resolves to (section 8). Answer from
    /// what the Thing itself was told, if possible: another resolver may give other addresses.
    /// The YANG type also allows an IP address as text. It is passed on unchanged; compare it as
    /// an address or answer [`Membership::Unknown`], but do not look it up as a name.
    DnsName(&'a str),
}

/// Controller class of the local DNS resolvers (RFC 8520 section 17.7).
pub const DNS_CONTROLLER: &str = "urn:ietf:params:mud:dns";

/// Controller class of the local NTP servers (RFC 8520 section 17.7).
pub const NTP_CONTROLLER: &str = "urn:ietf:params:mud:ntp";

impl Class<'_> {
    pub(crate) const fn has_empty_name(&self) -> bool {
        match self {
            Self::Manufacturer(name)
            | Self::SameManufacturer { authority: name }
            | Self::Model(name)
            | Self::Controller(name)
            | Self::MyController { mud_url: name }
            | Self::DnsName(name) => name.is_empty(),
            Self::LocalNetworks => false,
        }
    }

    /// Same hosts by definition: host names compare without ASCII case and without a trailing
    /// dot, `same-manufacturer` is `manufacturer` with this file's authority, URIs compare
    /// exactly.
    fn is_equivalent(&self, other: &Class<'_>) -> bool {
        match (self, other) {
            (
                Self::Manufacturer(a) | Self::SameManufacturer { authority: a },
                Class::Manufacturer(b) | Class::SameManufacturer { authority: b },
            )
            | (Self::DnsName(a), Class::DnsName(b)) => {
                without_final_dot(a).eq_ignore_ascii_case(without_final_dot(b))
            }
            (Self::Model(a), Class::Model(b))
            | (Self::Controller(a), Class::Controller(b))
            | (Self::MyController { mud_url: a }, Class::MyController { mud_url: b }) => a == b,
            (Self::LocalNetworks, Class::LocalNetworks) => true,
            _ => false,
        }
    }
}

fn without_final_dot(name: &str) -> &str {
    name.strip_suffix('.').unwrap_or(name)
}

impl fmt::Display for Class<'_> {
    /// Names come from the MUD file and are printed quoted and escaped.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Manufacturer(name) => write!(f, "manufacturer {name:?}"),
            Self::SameManufacturer { authority } => write!(f, "same-manufacturer {authority:?}"),
            Self::Model(url) => write!(f, "model {url:?}"),
            Self::LocalNetworks => f.write_str("local-networks"),
            Self::Controller(uri) => write!(f, "controller {uri:?}"),
            Self::MyController { mud_url } => write!(f, "my-controller of {mud_url:?}"),
            Self::DnsName(name) => write!(f, "dns name {name:?}"),
        }
    }
}

/// Answer of a [`Resolver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Membership {
    /// The address belongs to the class.
    Member,
    /// The class is known and the address does not belong to it.
    NotMember,
    /// The class is not configured, or the answer is not certain.
    Unknown,
}

/// Supplies the knowledge of the deployment: which hosts belong to a class.
///
/// Answer [`Membership::NotMember`] only if the members are really known. "Not configured"
/// and "the DNS answer was not seen" are [`Membership::Unknown`].
pub trait Resolver {
    /// Tells whether `remote` belongs to `class`.
    fn lookup(&self, class: Class<'_>, remote: IpAddr) -> Membership;
}

/// The complete member list of one class. An empty list means that nobody belongs to it.
///
/// Complete includes both IP versions: a list with only the IPv4 addresses of a host says that
/// its IPv6 addresses are **not** members. If only one version is known, use a [`Resolver`] that
/// answers [`Membership::Unknown`] for the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ClassEntry<'a> {
    /// The class.
    pub class: Class<'a>,
    /// All its members.
    pub members: &'a [Network],
}

impl<'a> ClassEntry<'a> {
    /// Creates an entry.
    #[must_use]
    pub const fn new(class: Class<'a>, members: &'a [Network]) -> Self {
        Self { class, members }
    }
}

/// A [`Resolver`] over a fixed table.
///
/// A class without an entry is [`Membership::Unknown`]. Several entries for one class are
/// combined. Host names compare without regard to ASCII case and a trailing dot; an entry
/// for [`Class::Manufacturer`] also answers for [`Class::SameManufacturer`] with that
/// authority.
///
/// ```rust
/// use embedded_sec_mud_policy::{Class, ClassEntry, ClassTable, Membership, Network, Resolver};
///
/// let lan: [Network; 1] = ["192.0.2.0/24".parse()?];
/// let entries = [ClassEntry::new(Class::LocalNetworks, &lan)];
/// let table = ClassTable::new(&entries);
///
/// assert_eq!(table.lookup(Class::LocalNetworks, "192.0.2.7".parse()?), Membership::Member);
/// assert_eq!(table.lookup(Class::LocalNetworks, "198.51.100.7".parse()?), Membership::NotMember);
/// assert_eq!(table.lookup(Class::DnsName("a.example.com"), "192.0.2.7".parse()?), Membership::Unknown);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClassTable<'a> {
    entries: &'a [ClassEntry<'a>],
}

impl<'a> ClassTable<'a> {
    /// Creates a table. With an empty slice every class is unknown.
    #[must_use]
    pub const fn new(entries: &'a [ClassEntry<'a>]) -> Self {
        Self { entries }
    }
}

impl Resolver for ClassTable<'_> {
    fn lookup(&self, class: Class<'_>, remote: IpAddr) -> Membership {
        let mut answer = Membership::Unknown;
        for entry in self.entries {
            if entry.class.is_equivalent(&class) {
                if entry.members.iter().any(|network| network.contains(remote)) {
                    return Membership::Member;
                }
                answer = Membership::NotMember;
            }
        }
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn equivalence() {
        let same = |a: Class<'_>, b: Class<'_>| a.is_equivalent(&b) && b.is_equivalent(&a);
        assert!(same(Class::DnsName("A.example.com"), Class::DnsName("a.example.com.")));
        assert!(!same(Class::DnsName("a.example.com"), Class::DnsName("b.example.com")));
        assert!(same(
            Class::Manufacturer("a.example.com"),
            Class::SameManufacturer {
                authority: "A.example.com"
            }
        ));
        // Same text, different kind of class.
        assert!(!same(Class::Manufacturer("a.example.com"), Class::DnsName("a.example.com")));
        assert!(!same(Class::Controller("urn:x"), Class::Model("urn:x")));
        // URIs are not normalised.
        assert!(!same(Class::Controller("urn:x"), Class::Controller("urn:X")));
        assert!(same(Class::LocalNetworks, Class::LocalNetworks));
    }

    #[test]
    fn entries_for_one_class_are_combined() {
        let first = [Network::host(ip("192.0.2.1"))];
        let second = [Network::host(ip("2001:db8::1"))];
        let entries = [
            ClassEntry::new(Class::LocalNetworks, &first),
            ClassEntry::new(Class::Controller("urn:x"), &[]),
            ClassEntry::new(Class::LocalNetworks, &second),
        ];
        let table = ClassTable::new(&entries);
        for (class, addr, expected) in [
            (Class::LocalNetworks, "192.0.2.1", Membership::Member),
            (Class::LocalNetworks, "2001:db8::1", Membership::Member),
            (Class::LocalNetworks, "192.0.2.2", Membership::NotMember),
            (Class::Controller("urn:x"), "192.0.2.1", Membership::NotMember),
            (Class::Controller("urn:y"), "192.0.2.1", Membership::Unknown),
        ] {
            assert_eq!(table.lookup(class, ip(addr)), expected, "{class} {addr}");
        }
        assert_eq!(
            ClassTable::new(&[]).lookup(Class::LocalNetworks, ip("192.0.2.1")),
            Membership::Unknown
        );
    }

    #[test]
    fn names_are_escaped() {
        assert_eq!(
            Class::Controller("a\n\u{1b}[31m").to_string(),
            "controller \"a\\n\\u{1b}[31m\""
        );
    }

    #[test]
    fn empty_names() {
        assert!(Class::Controller("").has_empty_name());
        assert!(!Class::Controller("x").has_empty_name());
        assert!(!Class::LocalNetworks.has_empty_name());
    }
}
