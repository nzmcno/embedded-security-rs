//! ICMPv6 checksum (RFC 4443 §2.3) over the IPv6 pseudo-header (RFC 8200
//! §8.1), using the 16-bit one's-complement sum of RFC 1071. Not a
//! cryptographic primitive; it only detects accidental corruption.

use core::net::Ipv6Addr;

/// IPv6 Next Header value of ICMPv6.
pub const NEXT_HEADER_ICMPV6: u8 = 58;

/// Running one's-complement sum, kept folded to 16 bits.
#[derive(Clone, Copy)]
struct Sum(u32);

impl Sum {
    fn add_word(&mut self, word: u16) {
        // self.0 <= 0xFFFF, so s <= 0x1FFFE and the fold result <= 0xFFFF.
        let s = self.0 + u32::from(word);
        self.0 = (s & 0xFFFF) + (s >> 16);
    }

    fn add_bytes(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(2);
        for pair in &mut chunks {
            if let [hi, lo] = pair {
                self.add_word(u16::from_be_bytes([*hi, *lo]));
            }
        }
        // An odd trailing byte is padded with a zero low byte (RFC 1071 §4.1).
        if let [last] = chunks.remainder() {
            self.add_word(u16::from_be_bytes([*last, 0]));
        }
    }

    fn pseudo_header(source: &Ipv6Addr, destination: &Ipv6Addr, len: u32) -> Self {
        let mut sum = Self(0);
        sum.add_bytes(&source.octets());
        sum.add_bytes(&destination.octets());
        let [a, b, c, d] = len.to_be_bytes();
        sum.add_word(u16::from_be_bytes([a, b]));
        sum.add_word(u16::from_be_bytes([c, d]));
        // three zero octets, then Next Header
        sum.add_word(u16::from(NEXT_HEADER_ICMPV6));
        sum
    }

    fn value(self) -> u16 {
        u16::try_from(self.0 & 0xFFFF).unwrap_or(0)
    }
}

/// Computes the ICMPv6 checksum of `icmp` (the whole ICMPv6 message) as the
/// sender would, treating the checksum field (octets 2..4) as zero.
///
/// Returns `None` if the message is shorter than 4 octets or longer than
/// `u32::MAX`. Intended for verification and synthetic fixtures; the crate
/// never sends messages.
#[must_use]
pub fn icmpv6_checksum(source: Ipv6Addr, destination: Ipv6Addr, icmp: &[u8]) -> Option<u16> {
    let len = u32::try_from(icmp.len()).ok()?;
    let head = icmp.get(..2)?;
    let tail = icmp.get(4..)?;
    let mut sum = Sum::pseudo_header(&source, &destination, len);
    sum.add_bytes(head);
    sum.add_bytes(tail);
    Some(!sum.value())
}

/// Verifies the checksum carried in `icmp`: the one's-complement sum over
/// pseudo-header and message (checksum field included) must be `0xFFFF`.
#[must_use]
pub fn verify_icmpv6_checksum(source: Ipv6Addr, destination: Ipv6Addr, icmp: &[u8]) -> bool {
    let Ok(len) = u32::try_from(icmp.len()) else {
        return false;
    };
    if icmp.len() < 4 {
        return false;
    }
    let mut sum = Sum::pseudo_header(&source, &destination, len);
    sum.add_bytes(icmp);
    sum.value() == 0xFFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    const FE80_2: Ipv6Addr = Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 2);
    const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 2);

    /// Router Solicitation without options, fe80::2 -> ff02::2.
    ///
    /// Hand derivation (16-bit words, end-around carry):
    ///
    /// ```text
    /// pseudo-header: src fe80 0000 0000 0000 0000 0000 0000 0002
    ///                dst ff02 0000 0000 0000 0000 0000 0000 0002
    ///                len 0000 0008   zero+nh 0000 003a
    /// message:       8500 (type 133, code 0) [checksum skipped] 0000 0000
    ///
    /// fe80 + ff02            = 1fd82 -> fd82 + 1 = fd83
    /// fd83 + 0002 + 0002     = fd87
    /// fd87 + 0008            = fd8f
    /// fd8f + 003a            = fdc9
    /// fdc9 + 8500            = 182c9 -> 82c9 + 1 = 82ca
    /// checksum = ~82ca       = 7d35
    /// check: 82ca + 7d35     = ffff
    /// ```
    const RS: [u8; 8] = [
        0x85, 0x00, // type 133 (RS), code 0
        0x7D, 0x35, // checksum (hand-derived above)
        0x00, 0x00, 0x00, 0x00, // reserved
    ];

    /// The same RS with a Source Link-Layer Address option 02:00:00:00:00:01.
    ///
    /// ```text
    /// pseudo sum without length as above: fd87 ; + len 0010 = fd97
    /// fd97 + 003a = fdd1 ; + 8500 = 182d1 -> 82d2
    /// option words: 0101 0200 0000 0001
    /// 82d2 + 0101 = 83d3 ; + 0200 = 85d3 ; + 0000 ; + 0001 = 85d4
    /// checksum = ~85d4 = 7a2b ; check 85d4 + 7a2b = ffff
    /// ```
    const RS_SLLA: [u8; 16] = [
        0x85, 0x00, 0x7A, 0x2B, // type, code, checksum
        0x00, 0x00, 0x00, 0x00, // reserved
        0x01, 0x01, // option type 1 (SLLA), length 1 (8 octets)
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // MAC 02:00:00:00:00:01
    ];

    #[test]
    fn hand_derived_known_answers() {
        assert_eq!(icmpv6_checksum(FE80_2, ALL_ROUTERS, &RS), Some(0x7D35));
        assert!(verify_icmpv6_checksum(FE80_2, ALL_ROUTERS, &RS));
        assert_eq!(icmpv6_checksum(FE80_2, ALL_ROUTERS, &RS_SLLA), Some(0x7A2B));
        assert!(verify_icmpv6_checksum(FE80_2, ALL_ROUTERS, &RS_SLLA));
    }

    #[test]
    fn corruption_and_wrong_pseudo_header_fail() {
        let mut bad = RS;
        bad[7] = 1;
        assert!(!verify_icmpv6_checksum(FE80_2, ALL_ROUTERS, &bad));
        // Same bytes but a different destination in the pseudo-header.
        let all_nodes = Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 1);
        assert!(!verify_icmpv6_checksum(FE80_2, all_nodes, &RS));
    }

    #[test]
    fn short_inputs() {
        assert_eq!(icmpv6_checksum(FE80_2, ALL_ROUTERS, &[]), None);
        assert_eq!(icmpv6_checksum(FE80_2, ALL_ROUTERS, &[0x85, 0, 0]), None);
        assert!(!verify_icmpv6_checksum(FE80_2, ALL_ROUTERS, &[0x85, 0, 0]));
        assert!(icmpv6_checksum(FE80_2, ALL_ROUTERS, &[0x85, 0, 0, 0]).is_some());
    }

    #[test]
    fn odd_length_round_trip() {
        let mut msg = [0x85, 0x00, 0x00, 0x00, 0xAB];
        let c = icmpv6_checksum(FE80_2, ALL_ROUTERS, &msg).unwrap_or_default();
        msg[2..4].copy_from_slice(&c.to_be_bytes());
        assert!(verify_icmpv6_checksum(FE80_2, ALL_ROUTERS, &msg));
    }
}
