use core::fmt;

use crate::mac::MacAddr;

/// Why input was not accepted as a BPDU, or why a baseline entry is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The frame is ordinary other traffic: no BPDU address and no BPDU
    /// header, or an EtherType frame such as LLDP.
    NotBpdu,
    /// The input is shorter than its headers or its BPDU type require.
    Truncated {
        /// Octets needed, counted from the start of the parsed unit.
        needed: usize,
        /// Octets present.
        available: usize,
    },
    /// The 802.3 length field is neither a length (up to 1500) nor an
    /// EtherType (from 1536).
    InvalidLength(u16),
    /// More than two VLAN tags in front of the length field.
    TooManyTags,
    /// A frame to a BPDU address does not carry a BPDU LLC header.
    UnexpectedLlc([u8; 3]),
    /// A frame to a BPDU address carries a SNAP header that is not PVST+.
    UnexpectedSnap {
        /// Organisation identifier.
        oui: [u8; 3],
        /// Protocol identifier.
        protocol: u16,
    },
    /// A BPDU header in a frame to an address that bridges do not use for it.
    UnexpectedDestination(MacAddr),
    /// A frame to a vendor's BPDU address whose format is not decoded here.
    UnsupportedEncapsulation(MacAddr),
    /// The protocol identifier is not 0.
    UnknownProtocolId(u16),
    /// The BPDU type is not 0x00, 0x02 or 0x80.
    UnknownBpduType {
        /// Protocol version octet.
        version: u8,
        /// Type octet.
        bpdu_type: u8,
    },
    /// Type 0x02 with version 0 or 1, which no bridge accepts.
    UnsupportedVersion(u8),
    /// A configured bridge priority is not a multiple of 4096.
    InvalidPriority(u16),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotBpdu => f.write_str("not a bpdu"),
            Self::Truncated { needed, available } => {
                write!(f, "input truncated: {needed} octets needed, {available} present")
            }
            Self::InvalidLength(n) => write!(f, "invalid 802.3 length field {n}"),
            Self::TooManyTags => f.write_str("more than two vlan tags"),
            Self::UnexpectedLlc([a, b, c]) => {
                write!(f, "unexpected llc header {a:02x} {b:02x} {c:02x}")
            }
            Self::UnexpectedSnap {
                oui: [a, b, c],
                protocol,
            } => write!(f, "unexpected snap header {a:02x}{b:02x}{c:02x} {protocol:04x}"),
            Self::UnexpectedDestination(mac) => write!(f, "bpdu header in a frame to {mac}"),
            Self::UnsupportedEncapsulation(mac) => {
                write!(f, "bpdu encapsulation of {mac} is not supported")
            }
            Self::UnknownProtocolId(id) => write!(f, "unknown protocol identifier {id:#06x}"),
            Self::UnknownBpduType { version, bpdu_type } => {
                write!(f, "unknown bpdu type {bpdu_type:#04x} (version {version})")
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "bpdu type 0x02 with unsupported version {v}")
            }
            Self::InvalidPriority(p) => {
                write!(f, "bridge priority {p} is not a multiple of 4096")
            }
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use crate::mac::MacAddr;
    use std::string::ToString;

    #[test]
    fn display_carries_observed_values() {
        let truncated = Error::Truncated {
            needed: 35,
            available: 34,
        };
        assert_eq!(
            truncated.to_string(),
            "input truncated: 35 octets needed, 34 present"
        );
        assert_eq!(
            Error::UnexpectedLlc([0x42, 0x42, 0x13]).to_string(),
            "unexpected llc header 42 42 13"
        );
        let snap = Error::UnexpectedSnap {
            oui: [0, 0, 0x0C],
            protocol: 0x010C,
        };
        assert_eq!(snap.to_string(), "unexpected snap header 00000c 010c");
        let mac = MacAddr([2, 0, 0, 0, 0, 9]);
        assert!(Error::UnexpectedDestination(mac)
            .to_string()
            .ends_with("02:00:00:00:00:09"));
        assert!(Error::UnsupportedEncapsulation(mac)
            .to_string()
            .contains("02:00:00:00:00:09"));
        assert!(Error::UnknownProtocolId(1).to_string().ends_with("0x0001"));
        let kind = Error::UnknownBpduType {
            version: 2,
            bpdu_type: 3,
        };
        assert_eq!(kind.to_string(), "unknown bpdu type 0x03 (version 2)");
        assert!(Error::InvalidLength(1501).to_string().ends_with("1501"));
        assert!(Error::UnsupportedVersion(1).to_string().ends_with('1'));
        assert!(Error::InvalidPriority(5).to_string().contains(" 5 "));
        assert_eq!(Error::NotBpdu.to_string(), "not a bpdu");
        assert_eq!(Error::TooManyTags.to_string(), "more than two vlan tags");
    }
}
