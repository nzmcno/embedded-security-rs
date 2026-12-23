//! IPv4 and IPv6 prefixes (`inet:ipv4-prefix`, `inet:ipv6-prefix` of RFC 6991).

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

/// IP version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpFamily {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl IpFamily {
    /// The family of an address.
    #[must_use]
    pub const fn of(addr: IpAddr) -> Self {
        match addr {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

/// Why a [`Network`] could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NetworkError {
    /// The text has no `/`.
    MissingPrefix,
    /// The part before `/` is not an IPv4 or IPv6 address.
    InvalidAddress,
    /// The prefix length is not a plain decimal number of at most 32 (IPv4) or 128 (IPv6).
    InvalidPrefix,
}

impl fmt::Display for NetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingPrefix => "prefix length missing",
            Self::InvalidAddress => "invalid ip address",
            Self::InvalidPrefix => "invalid prefix length",
        })
    }
}

impl core::error::Error for NetworkError {}

/// An IP prefix. Host bits are cleared, which RFC 6991 calls the canonical form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Network {
    addr: IpAddr,
    prefix: u8,
}

const fn mask_v4(prefix: u8) -> u32 {
    // Constructors guarantee prefix <= 32, so the shift amount is 0..=31.
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

const fn mask_v6(prefix: u8) -> u128 {
    // Constructors guarantee prefix <= 128, so the shift amount is 0..=127.
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix as u32)
    }
}

impl Network {
    /// Creates a network; host bits of `addr` are cleared.
    ///
    /// # Errors
    ///
    /// [`NetworkError::InvalidPrefix`] if `prefix` exceeds 32 (IPv4) or 128 (IPv6).
    pub const fn new(addr: IpAddr, prefix: u8) -> Result<Self, NetworkError> {
        let addr = match addr {
            IpAddr::V4(a) => {
                if prefix > 32 {
                    return Err(NetworkError::InvalidPrefix);
                }
                IpAddr::V4(Ipv4Addr::from_bits(a.to_bits() & mask_v4(prefix)))
            }
            IpAddr::V6(a) => {
                if prefix > 128 {
                    return Err(NetworkError::InvalidPrefix);
                }
                IpAddr::V6(Ipv6Addr::from_bits(a.to_bits() & mask_v6(prefix)))
            }
        };
        Ok(Self { addr, prefix })
    }

    /// The network that contains exactly `addr`.
    #[must_use]
    pub const fn host(addr: IpAddr) -> Self {
        let prefix = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Self { addr, prefix }
    }

    /// Network address.
    #[must_use]
    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    /// Prefix length.
    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// IP version of the network.
    #[must_use]
    pub const fn family(&self) -> IpFamily {
        IpFamily::of(self.addr)
    }

    /// `true` if `addr` is inside the network. Addresses of the other family never are.
    #[must_use]
    pub const fn contains(&self, addr: IpAddr) -> bool {
        match (self.addr, addr) {
            (IpAddr::V4(net), IpAddr::V4(a)) => a.to_bits() & mask_v4(self.prefix) == net.to_bits(),
            (IpAddr::V6(net), IpAddr::V6(a)) => a.to_bits() & mask_v6(self.prefix) == net.to_bits(),
            _ => false,
        }
    }
}

impl FromStr for Network {
    type Err = NetworkError;

    /// Parses `address/length`. The length is decimal without sign or leading zeros.
    fn from_str(text: &str) -> Result<Self, NetworkError> {
        let (addr, prefix) = text.split_once('/').ok_or(NetworkError::MissingPrefix)?;
        let addr: IpAddr = addr.parse().map_err(|_| NetworkError::InvalidAddress)?;
        Self::new(addr, parse_prefix(prefix).ok_or(NetworkError::InvalidPrefix)?)
    }
}

fn parse_prefix(text: &str) -> Option<u8> {
    // `u8::from_str` would accept a leading `+` and leading zeros.
    let digits = text.bytes().all(|b| b.is_ascii_digit());
    if !digits || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.parse().ok()
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    fn net(text: &str) -> Network {
        text.parse().unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn containment_at_prefix_edges() {
        assert!(net("0.0.0.0/0").contains(ip("255.255.255.255")));
        assert!(net("128.0.0.0/1").contains(ip("128.0.0.0")));
        assert!(!net("128.0.0.0/1").contains(ip("127.255.255.255")));
        assert!(net("192.0.2.2/31").contains(ip("192.0.2.3")));
        assert!(!net("192.0.2.2/31").contains(ip("192.0.2.4")));
        assert!(net("192.0.2.1/32").contains(ip("192.0.2.1")));
        assert!(!net("192.0.2.1/32").contains(ip("192.0.2.0")));

        assert!(net("::/0").contains(ip("2001:db8::1")));
        assert!(net("2001:db8::/32").contains(ip("2001:db8:ffff::1")));
        assert!(!net("2001:db8::/32").contains(ip("2001:db9::1")));
        assert!(net("2001:db8::2/127").contains(ip("2001:db8::3")));
        assert!(!net("2001:db8::1/128").contains(ip("2001:db8::")));
    }

    #[test]
    fn families_do_not_mix() {
        assert!(!net("0.0.0.0/0").contains(ip("::")));
        assert!(!net("::/0").contains(ip("192.0.2.1")));
        assert_eq!(net("0.0.0.0/0").family(), IpFamily::V4);
        assert_eq!(net("::/0").family(), IpFamily::V6);
    }

    #[test]
    fn host_bits_are_cleared() {
        assert_eq!(net("192.0.2.77/24"), net("192.0.2.0/24"));
        assert_eq!(net("2001:db8::77/64").to_string(), "2001:db8::/64");
        assert_eq!(Network::host(ip("192.0.2.1")), net("192.0.2.1/32"));
        assert_eq!(Network::host(ip("2001:db8::1")), net("2001:db8::1/128"));
    }

    #[test]
    fn invalid_text_is_rejected() {
        use NetworkError::{InvalidAddress, InvalidPrefix, MissingPrefix};
        for (text, error) in [
            ("", MissingPrefix),
            ("192.0.2.1", MissingPrefix),
            ("/24", InvalidAddress),
            ("192.0.2/24", InvalidAddress),
            ("cloud.example.com/24", InvalidAddress),
            ("192.0.2.0/", InvalidPrefix),
            ("192.0.2.0/33", InvalidPrefix),
            ("192.0.2.0/+8", InvalidPrefix),
            ("192.0.2.0/08", InvalidPrefix),
            ("192.0.2.0/ 8", InvalidPrefix),
            ("192.0.2.0/256", InvalidPrefix),
            ("192.0.2.0/24/8", InvalidPrefix),
            ("2001:db8::/129", InvalidPrefix),
        ] {
            assert_eq!(text.parse::<Network>(), Err(error), "{text:?}");
        }
    }
}
