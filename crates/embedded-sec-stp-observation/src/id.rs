//! Bridge identifiers, port identifiers and timer values.

use core::fmt;

use crate::mac::MacAddr;

/// Bridge identifier (802.1Q clause 14.2.5): a 16-bit priority field and the
/// bridge address.
///
/// `Ord` follows the protocol: the smaller identifier is the better one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BridgeId {
    /// First two octets: priority (upper 4 bits) and system ID extension.
    pub priority_field: u16,
    /// Bridge address.
    pub mac: MacAddr,
}

impl BridgeId {
    /// Combines a priority field and an address.
    #[must_use]
    pub const fn new(priority_field: u16, mac: MacAddr) -> Self {
        Self {
            priority_field,
            mac,
        }
    }

    /// Reads the eight octets of the wire format.
    #[must_use]
    pub const fn from_octets(o: [u8; 8]) -> Self {
        Self {
            priority_field: u16::from_be_bytes([o[0], o[1]]),
            mac: MacAddr([o[2], o[3], o[4], o[5], o[6], o[7]]),
        }
    }

    /// Settable priority, a multiple of 4096.
    #[must_use]
    pub const fn priority(self) -> u16 {
        self.priority_field & 0xF000
    }

    /// System ID extension: 0 for the common tree, the MSTID for an MSTI, and
    /// usually the VLAN for PVST+.
    #[must_use]
    pub const fn system_id_extension(self) -> u16 {
        self.priority_field & 0x0FFF
    }
}

impl fmt::Display for BridgeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.priority_field, self.mac)
    }
}

/// Port identifier (802.1Q clause 14.2.7): 4-bit priority, 12-bit number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PortId(pub u16);

impl PortId {
    /// Port priority, a multiple of 16.
    #[must_use]
    pub const fn priority(self) -> u8 {
        self.0.to_be_bytes()[0] & 0xF0
    }

    /// Port number, 1 to 4095. 0 is not a valid number.
    #[must_use]
    pub const fn number(self) -> u16 {
        self.0 & 0x0FFF
    }
}

/// Timer value in units of 1/256 second (802.1Q clause 14.2.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Timer(pub u16);

impl Timer {
    /// A value of whole seconds.
    #[must_use]
    pub const fn from_secs(seconds: u8) -> Self {
        Self(u16::from_be_bytes([seconds, 0]))
    }

    /// Milliseconds, rounded down.
    #[must_use]
    pub const fn as_millis(self) -> u32 {
        // At most 65535 * 1000, which fits. `as` widens; `From` is not const.
        self.0 as u32 * 1000 / 256
    }
}

impl fmt::Display for Timer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = self.as_millis();
        write!(f, "{}.{:03} s", ms / 1000, ms % 1000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn bridge_id_fields_and_order() {
        // 0x8001: priority 32768, extension 1.
        let id = BridgeId::from_octets([0x80, 0x01, 2, 0, 0, 0, 0, 1]);
        assert_eq!(id.priority(), 32768);
        assert_eq!(id.system_id_extension(), 1);
        assert_eq!(id.to_string(), "32769/02:00:00:00:00:01");
        let better_priority = BridgeId::new(0x1000, MacAddr([2, 0, 0, 0, 0, 9]));
        let better_mac = BridgeId::new(0x8001, MacAddr([2, 0, 0, 0, 0, 0]));
        assert!(better_priority < id);
        assert!(better_mac < id);
    }

    #[test]
    fn port_id_fields() {
        let p = PortId(0x8123);
        assert_eq!(p.priority(), 128);
        assert_eq!(p.number(), 0x123);
    }

    #[test]
    fn timer_units() {
        assert_eq!(Timer::from_secs(20), Timer(0x1400));
        assert_eq!(Timer(0x0200).as_millis(), 2000);
        assert_eq!(Timer(1).as_millis(), 3); // 3.9 ms, rounded down
        assert_eq!(Timer(u16::MAX).as_millis(), 255_996);
        assert_eq!(Timer(0x0080).to_string(), "0.500 s");
    }
}
