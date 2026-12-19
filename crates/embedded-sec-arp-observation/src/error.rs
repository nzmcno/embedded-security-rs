use core::fmt;

/// Errors returned by the ARP parsers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Input ended before a complete header or packet was read.
    Truncated,
    /// The Ethernet frame's EtherType (after an optional 802.1Q tag) is not
    /// ARP (0x0806). Carries the observed EtherType.
    NotArp(u16),
    /// ARP hardware type is not Ethernet (1). Carries the observed value.
    UnsupportedHardwareType(u16),
    /// ARP protocol type is not IPv4 (0x0800). Carries the observed value.
    UnsupportedProtocolType(u16),
    /// Hardware address length is not 6. Carries the observed value.
    InvalidHardwareLength(u8),
    /// Protocol address length is not 4. Carries the observed value.
    InvalidProtocolLength(u8),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::NotArp(t) => write!(f, "ethertype {t:#06x} is not arp"),
            Self::UnsupportedHardwareType(t) => {
                write!(f, "unsupported arp hardware type {t} (expected 1, ethernet)")
            }
            Self::UnsupportedProtocolType(t) => {
                write!(f, "unsupported arp protocol type {t:#06x} (expected 0x0800, ipv4)")
            }
            Self::InvalidHardwareLength(n) => {
                write!(f, "invalid arp hardware address length {n} (expected 6)")
            }
            Self::InvalidProtocolLength(n) => {
                write!(f, "invalid arp protocol address length {n} (expected 4)")
            }
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_carries_observed_values() {
        assert_eq!(Error::NotArp(0x0800).to_string(), "ethertype 0x0800 is not arp");
        assert!(Error::UnsupportedHardwareType(6).to_string().contains('6'));
        assert!(Error::UnsupportedProtocolType(0x86dd).to_string().contains("0x86dd"));
        assert!(Error::InvalidHardwareLength(8).to_string().contains('8'));
        assert!(Error::InvalidProtocolLength(16).to_string().contains("16"));
        assert_eq!(Error::Truncated.to_string(), "input truncated");
    }
}
