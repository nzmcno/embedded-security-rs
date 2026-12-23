//! Crate error type.

use core::fmt;

/// Errors from building CIDRs, rules, flows and rule sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Address text is not a valid IPv4 or IPv6 address.
    InvalidAddress,
    /// Prefix length is malformed or larger than 32 (IPv4) / 128 (IPv6).
    InvalidPrefix,
    /// The network address has bits set below the prefix length.
    HostBitsSet,
    /// Port text is not `any`, a decimal port or a decimal `start-end` range.
    InvalidPort,
    /// A port range has `start > end` and would match nothing.
    PortRangeInverted,
    /// A rule names an IPv4 network on one side and an IPv6 network on the other.
    AddressFamilyMismatch,
    /// A source or destination port constraint was given for a protocol other
    /// than TCP (6) or UDP (17), including "any protocol".
    PortsRequireTcpOrUdp,
    /// The fixed-capacity rule set is full.
    CapacityExceeded,
    /// A flow's source and destination addresses are of different families.
    MixedFlowFamilies,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidAddress => "invalid ip address",
            Self::InvalidPrefix => "invalid prefix length",
            Self::HostBitsSet => "host bits set below the prefix length",
            Self::InvalidPort => "invalid port or port range",
            Self::PortRangeInverted => "port range start is greater than its end",
            Self::AddressFamilyMismatch => "rule mixes ipv4 and ipv6",
            Self::PortsRequireTcpOrUdp => "port constraints require protocol tcp or udp",
            Self::CapacityExceeded => "rule set capacity exceeded",
            Self::MixedFlowFamilies => "flow source and destination families differ",
        })
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_and_nonempty() {
        let all = [
            Error::InvalidAddress,
            Error::InvalidPrefix,
            Error::HostBitsSet,
            Error::InvalidPort,
            Error::PortRangeInverted,
            Error::AddressFamilyMismatch,
            Error::PortsRequireTcpOrUdp,
            Error::CapacityExceeded,
            Error::MixedFlowFamilies,
        ];
        for e in all {
            let s = e.to_string();
            assert!(!s.is_empty());
            assert_eq!(s, s.to_lowercase());
        }
    }
}
