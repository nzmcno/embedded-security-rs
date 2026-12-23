//! IPv4 addresses with masks, as numbers.

/// All addresses that agree with `addr` in the bits of `mask`. The mask may have
/// holes. Bits of `addr` outside the mask are 0.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Net {
    addr: u32,
    mask: u32,
}

impl Net {
    pub(crate) const ALL: Self = Self { addr: 0, mask: 0 };

    pub(crate) const fn new(addr: u32, mask: u32) -> Self {
        Self {
            addr: addr & mask,
            mask,
        }
    }

    /// Number of bits that are not decided.
    #[cfg(test)]
    pub(crate) const fn open_bits(self) -> u32 {
        self.mask.count_zeros()
    }

    pub(crate) const fn is_one_address(self) -> bool {
        self.mask == u32::MAX
    }

    pub(crate) const fn overlaps(self, other: Self) -> bool {
        (self.addr ^ other.addr) & self.mask & other.mask == 0
    }

    pub(crate) const fn is_inside(self, other: Self) -> bool {
        other.mask & !self.mask == 0 && self.addr & other.mask == other.addr
    }

    /// Splits by the highest bit that `by` decides and `self` does not: the half of
    /// `by`, then the other one. `None` if there is no such bit.
    pub(crate) const fn split(self, by: Self) -> Option<(Self, Self)> {
        let open = by.mask & !self.mask;
        if open == 0 {
            return None;
        }
        // At least one bit is set, so there are at most 31 leading zeros.
        let bit = 1_u32 << (31 - open.leading_zeros());
        let mask = self.mask | bit;
        let same = self.addr | (by.addr & bit);
        Some((Self::new(same, mask), Self::new(same ^ bit, mask)))
    }

    /// Whether all addresses are for private networks at home or of a provider, or
    /// for a single link.
    pub(crate) fn is_private(self) -> bool {
        PRIVATE.iter().any(|net| self.is_inside(*net))
    }

    /// Whether no address can be one of the public internet, in the view of
    /// miniupnpd.
    pub(crate) fn is_reserved(self) -> bool {
        self.is_private() || SPECIAL.iter().any(|net| self.is_inside(*net))
    }
}

const fn net(address: [u8; 4], prefix: u32) -> Net {
    let mask = match prefix_mask(prefix) {
        Some(mask) => mask,
        None => u32::MAX,
    };
    Net::new(u32::from_be_bytes(address), mask)
}

const PRIVATE: [Net; 5] = [
    net([10, 0, 0, 0], 8),
    net([172, 16, 0, 0], 12),
    net([192, 168, 0, 0], 16),
    net([100, 64, 0, 0], 10),
    net([169, 254, 0, 0], 16),
];

/// The other ranges that miniupnpd does not take for public.
const SPECIAL: [Net; 13] = [
    net([0, 0, 0, 0], 8),
    net([127, 0, 0, 0], 8),
    // Documentation.
    net([192, 0, 2, 0], 24),
    net([198, 51, 100, 0], 24),
    net([203, 0, 113, 0], 24),
    // Protocols and services.
    net([192, 0, 0, 0], 24),
    net([192, 31, 196, 0], 24),
    net([192, 52, 193, 0], 24),
    net([192, 88, 99, 0], 24),
    net([192, 175, 48, 0], 24),
    // Benchmarks.
    net([198, 18, 0, 0], 15),
    // Multicast, and everything above.
    net([224, 0, 0, 0], 4),
    net([240, 0, 0, 0], 4),
];

pub(crate) const fn prefix_mask(prefix: u32) -> Option<u32> {
    match prefix {
        0 => Some(0),
        1..=32 => Some(u32::MAX << (32 - prefix)),
        _ => None,
    }
}

/// Whether the mask is a prefix, without holes.
pub(crate) const fn is_prefix(mask: u32) -> bool {
    mask.leading_ones() + mask.trailing_zeros() >= 32
}

/// An address that was read from the text.
#[derive(Clone, Copy)]
pub(crate) struct Address {
    pub(crate) value: u32,
    /// A number has a leading zero, which makes it octal.
    pub(crate) has_leading_zero: bool,
}

/// Four numbers with dots.
pub(crate) fn address(text: &[u8]) -> Option<Address> {
    let mut parts = text.split(|byte| *byte == b'.');
    let mut address = Address {
        value: 0,
        has_leading_zero: false,
    };
    for _ in 0..4 {
        let part = parts.next()?;
        let is_octal = matches!(part, [b'0', _, ..]);
        address.has_leading_zero |= is_octal;
        address.value = (address.value << 8) | octet(part, if is_octal { 8 } else { 10 })?;
    }
    match parts.next() {
        Some(_) => None,
        None => Some(address),
    }
}

fn octet(text: &[u8], radix: u32) -> Option<u32> {
    let mut value = 0;
    if text.is_empty() {
        return None;
    }
    for byte in text {
        let digit = char::from(*byte).to_digit(radix)?;
        // At most 255 * 10 + 9.
        value = value * radix + digit;
        if value > 255 {
            return None;
        }
    }
    Some(value)
}

/// What stands behind the `/`: a number of bits or four numbers with dots.
pub(crate) fn mask(text: &[u8]) -> Option<u32> {
    if text.contains(&b'.') {
        return address(text).map(|address| address.value);
    }
    let mut prefix = 0_u32;
    if text.is_empty() {
        return None;
    }
    for byte in text {
        prefix = prefix
            .saturating_mul(10)
            .saturating_add(char::from(*byte).to_digit(10)?);
    }
    prefix_mask(prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> Option<u32> {
        address(text.as_bytes()).map(|address| address.value)
    }

    #[test]
    fn addresses() {
        assert_eq!(value("192.168.1.10"), Some(0xC0A8_010A));
        // Octal: 010 is 8.
        assert_eq!(value("192.168.010.1"), Some(0xC0A8_0801));
        assert!(address(b"192.168.010.1").is_some_and(|address| address.has_leading_zero));
        assert!(address(b"0.0.0.0").is_some_and(|address| !address.has_leading_zero));
        for wrong in ["", "1.2.3", "1.2.3.4.5", "1.2.3.256", "1.2..4", "1.2.3.08", "1.2.3.x"] {
            assert_eq!(value(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn masks() {
        assert_eq!(mask(b"0"), Some(0));
        assert_eq!(mask(b"24"), Some(0xFFFF_FF00));
        assert_eq!(mask(b"32"), Some(u32::MAX));
        assert_eq!(mask(b"255.255.0.0"), Some(0xFFFF_0000));
        for wrong in ["", "33", "24x", "-1", "255.255", "99999999999"] {
            assert_eq!(mask(wrong.as_bytes()), None, "{wrong}");
        }
        assert!(is_prefix(0) && is_prefix(u32::MAX) && is_prefix(0xFFFF_FE00));
        assert!(!is_prefix(0xFF) && !is_prefix(0xFFFF_00FF));
    }

    #[test]
    fn sets() {
        let home = net([192, 168, 1, 0], 24);
        let host = net([192, 168, 1, 7], 32);
        assert!(host.is_inside(home) && !home.is_inside(host) && home.is_inside(Net::ALL));
        assert!(home.overlaps(host) && !home.overlaps(net([192, 168, 2, 0], 24)));
        // The last number is 7, in every network.
        let scattered = Net::new(0xC0A8_0107, 0xFF);
        assert!(scattered.overlaps(home) && !scattered.is_inside(home));
        assert!(host.is_inside(scattered));
    }

    #[test]
    fn halves() {
        let home = net([192, 168, 1, 0], 24);
        let host = net([192, 168, 1, 200], 32);
        let Some((same, other)) = home.split(host) else {
            panic!("the host is smaller");
        };
        assert!(same == net([192, 168, 1, 128], 25) && other == net([192, 168, 1, 0], 25));
        assert!(home.split(Net::ALL).is_none() && host.split(home).is_none());
    }

    #[test]
    fn ranges() {
        assert!(net([172, 31, 0, 0], 16).is_private() && !net([172, 32, 0, 0], 16).is_private());
        assert!(!net([192, 168, 0, 0], 15).is_private() && !Net::ALL.is_reserved());
        assert!(net([203, 0, 113, 9], 32).is_reserved() && !net([1, 2, 3, 4], 32).is_reserved());
    }
}
