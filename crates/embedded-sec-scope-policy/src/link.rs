//! Link-layer identifiers: EUI-48 MAC addresses and prefixes (OUI = first 24
//! bits, IEEE 802), Bluetooth LE device addresses, and Wi-Fi SSIDs.

use core::fmt;

use crate::net::split_prefixed;
use crate::ScopeError;

/// An EUI-48 address (MAC, BSSID), most significant byte first.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddr(pub [u8; 6]);

const fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl MacAddr {
    /// Strictly parses `xx:xx:xx:xx:xx:xx` (exactly 17 characters, hex
    /// digits in either case, `:` separators only).
    ///
    /// # Errors
    ///
    /// [`ScopeError::InvalidAddress`].
    pub fn parse(text: &str) -> Result<Self, ScopeError> {
        let b = text.as_bytes();
        if b.len() != 17 {
            return Err(ScopeError::InvalidAddress);
        }
        let mut out = [0u8; 6];
        for (i, byte) in out.iter_mut().enumerate() {
            // i <= 5, so base <= 15 and base + 2 <= 17 = b.len().
            let base = i * 3;
            let hi = b.get(base).copied().and_then(hex_value);
            let lo = b.get(base + 1).copied().and_then(hex_value);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return Err(ScopeError::InvalidAddress);
            };
            if i < 5 && b.get(base + 2) != Some(&b':') {
                return Err(ScopeError::InvalidAddress);
            }
            *byte = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    /// The address as a 48-bit integer in the low bits of a `u64`.
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        let b = self.0;
        ((b[0] as u64) << 40)
            | ((b[1] as u64) << 32)
            | ((b[2] as u64) << 24)
            | ((b[3] as u64) << 16)
            | ((b[4] as u64) << 8)
            | (b[5] as u64)
    }

    /// The octets.
    #[must_use]
    pub const fn octets(self) -> [u8; 6] {
        self.0
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MacAddr({self})")
    }
}

const fn mask48(bits: u8) -> u64 {
    // Caller guarantees bits <= 48; the shift amount is then 16..=63.
    if bits == 0 {
        0
    } else {
        (u64::MAX << (64 - bits as u32)) >> 16
    }
}

/// A MAC address prefix of 0..=48 bits (24 = OUI, 28 = MA-M, 36 = MA-S,
/// 48 = exact address).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacPrefix {
    value: u64,
    bits: u8,
}

impl MacPrefix {
    /// Strict constructor: bits below the prefix must be zero.
    ///
    /// # Errors
    ///
    /// [`ScopeError::InvalidPrefix`] for `bits > 48`,
    /// [`ScopeError::HostBitsSet`] for set bits below the prefix.
    pub const fn new(addr: MacAddr, bits: u8) -> Result<Self, ScopeError> {
        if bits > 48 {
            return Err(ScopeError::InvalidPrefix);
        }
        let value = addr.to_u64();
        if value & !mask48(bits) != 0 {
            return Err(ScopeError::HostBitsSet);
        }
        Ok(Self { value, bits })
    }

    /// A 24-bit OUI prefix.
    #[must_use]
    pub const fn oui(oui: [u8; 3]) -> Self {
        let value = MacAddr([oui[0], oui[1], oui[2], 0, 0, 0]).to_u64();
        Self { value, bits: 24 }
    }

    /// An exact address (48 bits).
    #[must_use]
    pub const fn exact(addr: MacAddr) -> Self {
        Self {
            value: addr.to_u64(),
            bits: 48,
        }
    }

    /// Strictly parses `xx:xx:xx:xx:xx:xx/bits` (prefix mandatory).
    ///
    /// # Errors
    ///
    /// [`ScopeError::InvalidPrefix`], [`ScopeError::InvalidAddress`] or
    /// [`ScopeError::HostBitsSet`].
    pub fn parse(text: &str) -> Result<Self, ScopeError> {
        let (addr, bits) = split_prefixed(text, 48)?;
        Self::new(MacAddr::parse(addr)?, bits)
    }

    /// `true` if `addr` starts with this prefix.
    #[must_use]
    pub const fn contains(&self, addr: MacAddr) -> bool {
        addr.to_u64() & mask48(self.bits) == self.value
    }

    /// Prefix length in bits.
    #[must_use]
    pub const fn bits(&self) -> u8 {
        self.bits
    }
}

impl fmt::Debug for MacPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.value.to_be_bytes();
        let addr = MacAddr([b[2], b[3], b[4], b[5], b[6], b[7]]);
        write!(f, "MacPrefix({addr}/{})", self.bits)
    }
}

/// Bluetooth LE device address type (Core Specification Vol 6, Part B, 1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum BleAddrKind {
    /// Public device address (IEEE-assigned).
    Public,
    /// Random device address (static or private).
    Random,
}

/// A Bluetooth LE device address with its type. Matching is exact on both.
///
/// Resolvable private addresses rotate; authorizing them by value is only
/// meaningful for their lifetime. Identity resolution (IRK) is out of scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BleAddress {
    /// Address, most significant byte first (as displayed).
    pub addr: MacAddr,
    /// Address type.
    pub kind: BleAddrKind,
}

impl BleAddress {
    /// Creates a BLE address.
    #[must_use]
    pub const fn new(addr: MacAddr, kind: BleAddrKind) -> Self {
        Self { addr, kind }
    }
}

/// A Wi-Fi SSID: 1..=32 octets (IEEE 802.11 SSID element), matched as exact
/// octets (case-sensitive; SSIDs are not necessarily UTF-8).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ssid<'a>(&'a [u8]);

impl<'a> Ssid<'a> {
    /// Validates length.
    ///
    /// # Errors
    ///
    /// [`ScopeError::InvalidSsid`] for empty (hidden/wildcard) or more than
    /// 32 octets.
    pub const fn new(octets: &'a [u8]) -> Result<Self, ScopeError> {
        if octets.is_empty() || octets.len() > 32 {
            return Err(ScopeError::InvalidSsid);
        }
        Ok(Self(octets))
    }

    /// The octets.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl fmt::Debug for Ssid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ssid(\"")?;
        for chunk in self.0.utf8_chunks() {
            for c in chunk.valid().chars() {
                write!(f, "{}", c.escape_debug())?;
            }
            for b in chunk.invalid() {
                write!(f, "\\x{b:02x}")?;
            }
        }
        f.write_str("\")")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAA: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);

    #[test]
    fn mac_parse() {
        assert_eq!(MacAddr::parse("02:00:00:00:00:01"), Ok(LAA));
        assert_eq!(
            MacAddr::parse("0A:bC:00:00:00:FF"),
            Ok(MacAddr([0x0A, 0xBC, 0, 0, 0, 0xFF]))
        );
        for bad in [
            "",
            "02:00:00:00:00",
            "02:00:00:00:00:01:",
            "02-00-00-00-00-01",
            "02:00:00:00:00:0g",
            "020000000001",
            " 2:00:00:00:00:01",
            "02:00:00:00:00:1",
            "02::00:00:00:00:01",
        ] {
            assert_eq!(MacAddr::parse(bad), Err(ScopeError::InvalidAddress), "{bad}");
        }
        assert_eq!(std::format!("{LAA}"), "02:00:00:00:00:01");
    }

    #[test]
    fn mask48_values() {
        assert_eq!(mask48(0), 0);
        assert_eq!(mask48(1), 0x8000_0000_0000);
        assert_eq!(mask48(24), 0xFFFF_FF00_0000);
        assert_eq!(mask48(48), 0xFFFF_FFFF_FFFF);
    }

    #[test]
    fn prefixes() {
        let oui = MacPrefix::oui([0x02, 0x00, 0x00]);
        assert!(oui.contains(LAA));
        assert!(oui.contains(MacAddr([0x02, 0, 0, 0xFF, 0xFF, 0xFF])));
        assert!(!oui.contains(MacAddr([0x02, 0, 0x01, 0, 0, 0])));
        assert_eq!(MacPrefix::parse("02:00:00:00:00:00/24"), Ok(oui));

        let exact = MacPrefix::exact(LAA);
        assert!(exact.contains(LAA));
        assert!(!exact.contains(MacAddr([0x02, 0, 0, 0, 0, 0x02])));
        assert_eq!(MacPrefix::parse("02:00:00:00:00:01/48"), Ok(exact));

        let any = MacPrefix::parse("00:00:00:00:00:00/0").unwrap();
        assert!(any.contains(MacAddr([0xFF; 6])));

        assert_eq!(MacPrefix::new(LAA, 24), Err(ScopeError::HostBitsSet));
        assert_eq!(MacPrefix::new(LAA, 49), Err(ScopeError::InvalidPrefix));
        assert_eq!(
            MacPrefix::parse("02:00:00:00:00:01"),
            Err(ScopeError::InvalidPrefix)
        );
        assert_eq!(
            MacPrefix::parse("02:00:00:00:00:00/024"),
            Err(ScopeError::InvalidPrefix)
        );
    }

    #[test]
    fn ssid_bounds_and_debug() {
        assert_eq!(Ssid::new(b""), Err(ScopeError::InvalidSsid));
        assert!(Ssid::new(b"x").is_ok());
        assert!(Ssid::new(&[b'a'; 32]).is_ok());
        assert_eq!(Ssid::new(&[b'a'; 33]), Err(ScopeError::InvalidSsid));
        let s = Ssid::new(b"lab\xffnet").unwrap();
        assert_eq!(std::format!("{s:?}"), "Ssid(\"lab\\xffnet\")");
    }
}
