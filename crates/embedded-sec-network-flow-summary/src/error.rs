use core::fmt;

/// Errors returned by this crate.
///
/// The core [`FlowTable`](crate::FlowTable) API is infallible; these errors
/// are produced by the optional `etherparse` packet bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The bytes could not be sliced as a valid Ethernet / IP / transport
    /// packet (truncated or inconsistent headers).
    Malformed,
    /// The packet is well formed but carries no IPv4 or IPv6 layer
    /// (for example ARP or an unknown EtherType).
    NotIp,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed or truncated packet headers"),
            Self::NotIp => f.write_str("packet does not contain an IPv4 or IPv6 layer"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_messages_are_lowercase_and_distinct() {
        let a = Error::Malformed.to_string();
        let b = Error::NotIp.to_string();
        assert_ne!(a, b);
        assert!(a.chars().next().is_some_and(|c| c.is_lowercase()));
        assert!(b.chars().next().is_some_and(|c| c.is_lowercase()));
    }
}
