//! Internet checksum (RFC 1071) for the IPv4 header. This is an error-detection
//! code, not cryptography.

/// Maximum IPv4 header length (IHL 15 × 4).
const MAX_IPV4_HEADER: usize = 60;
/// Offset of the IPv4 header checksum field.
const IPV4_CHECKSUM_OFFSET: usize = 10;

/// Ones'-complement sum of big-endian 16-bit words, folded to 16 bits and
/// complemented. An odd trailing byte is padded with zero.
pub(crate) fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut words = data.chunks_exact(2);
    for w in &mut words {
        if let [hi, lo] = w {
            sum += u32::from(u16::from_be_bytes([*hi, *lo]));
            // Fold on every step: before the add sum <= 0x1_0001, after the add
            // <= 0x2_0000, after the fold <= 0x1_0001 again; it never overflows.
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
    }
    if let [last] = words.remainder() {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    // After folding, sum <= 0xFFFF.
    !(sum as u16)
}

/// Computes the IPv4 header checksum (RFC 791 §3.1, RFC 1071) of the header
/// at the start of `header`, treating the checksum field as zero.
///
/// Returns `None` if the slice does not start with a complete IPv4 header
/// (version 4, IHL >= 5, IHL × 4 bytes present).
#[must_use]
pub fn ipv4_header_checksum(header: &[u8]) -> Option<u16> {
    let first = *header.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(first & 0x0F) * 4;
    if ihl < 20 {
        return None;
    }
    let src = header.get(..ihl)?;
    let mut buf = [0u8; MAX_IPV4_HEADER];
    let dst = buf.get_mut(..ihl)?;
    dst.copy_from_slice(src);
    if let Some(cs) = dst.get_mut(IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2) {
        cs.fill(0);
    }
    Some(internet_checksum(dst))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic IPv4 header: 45 00 0020 0001 0000 40 11 [8E90] C0000201 C6336407
    /// (192.0.2.1 -> 198.51.100.7, UDP, total length 32).
    const HDR: [u8; 20] = [
        0x45, 0x00, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x8E, 0x90, 0xC0, 0x00,
        0x02, 0x01, 0xC6, 0x33, 0x64, 0x07,
    ];

    #[test]
    fn known_answer_hand_derived() {
        // Words: 4500+0020+0001+0000+4011 = 0x8532; +C000 = 0x1_4532;
        // +0201 = 0x1_4733; +C633 = 0x2_0D66; +6407 = 0x2_716D.
        // Fold: 0x716D + 0x2 = 0x716F; complement = 0x8E90.
        assert_eq!(ipv4_header_checksum(&HDR), Some(0x8E90));
    }

    #[test]
    fn valid_header_sums_to_zero() {
        // Summing a header including a correct checksum gives 0xFFFF, i.e. 0 after complement.
        assert_eq!(internet_checksum(&HDR), 0);
    }

    #[test]
    fn odd_length_padding() {
        // [0x01] is treated as 0x0100 -> complement 0xFEFF.
        assert_eq!(internet_checksum(&[0x01]), 0xFEFF);
        assert_eq!(internet_checksum(&[]), 0xFFFF);
    }

    #[test]
    fn large_input_does_not_overflow() {
        let data = std::vec![0xFFu8; 200_001];
        let _ = internet_checksum(&data);
    }

    #[test]
    fn rejects_non_ipv4_and_short() {
        assert_eq!(ipv4_header_checksum(&[]), None);
        assert_eq!(ipv4_header_checksum(&HDR[..19]), None);
        let mut v6 = HDR;
        v6[0] = 0x65;
        assert_eq!(ipv4_header_checksum(&v6), None);
        let mut short_ihl = HDR;
        short_ihl[0] = 0x44;
        assert_eq!(ipv4_header_checksum(&short_ihl), None);
        let mut long_ihl = HDR;
        long_ihl[0] = 0x46; // claims 24 bytes, only 20 present
        assert_eq!(ipv4_header_checksum(&long_ihl), None);
    }
}
