//! Address masking primitives over single address fields.

use crate::pseudonym::{keyed_fill, PseudonymKey, MAC_DOMAIN};
use crate::{IpAction, MacAction};

/// I/G (individual/group) bit of the first MAC octet (IEEE 802 EUI-48).
const MAC_GROUP_BIT: u8 = 0x01;
/// U/L (universal/local) bit of the first MAC octet.
const MAC_LOCAL_BIT: u8 = 0x02;
/// Largest address handled (IPv6).
const MAX_ADDR_LEN: usize = 16;

/// Outcome of masking one address field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Masked {
    /// Field left unchanged (policy `Keep`, broadcast, full prefix, bad length).
    No,
    /// Field masked or pseudonymised as requested.
    Yes,
    /// Pseudonymisation requested but unavailable; field zeroed instead.
    Fallback,
}

fn zero_mac(addr: &mut [u8], flags: u8) {
    for b in addr.iter_mut() {
        *b = 0;
    }
    if let Some(first) = addr.first_mut() {
        *first = flags;
    }
}

/// Masks a 6-byte MAC address in place.
pub(crate) fn mac(
    addr: &mut [u8],
    action: MacAction,
    preserve_flags: bool,
    key: Option<&PseudonymKey>,
) -> Masked {
    if addr.len() != 6 || addr.iter().all(|&b| b == 0xFF) {
        return Masked::No;
    }
    let first = addr.first().copied().unwrap_or(0);
    let flags = if preserve_flags {
        first & (MAC_GROUP_BIT | MAC_LOCAL_BIT)
    } else {
        0
    };
    match action {
        MacAction::Keep => Masked::No,
        MacAction::ZeroAll => {
            zero_mac(addr, flags);
            Masked::Yes
        }
        MacAction::KeepOui => {
            for b in addr.iter_mut().skip(3) {
                *b = 0;
            }
            Masked::Yes
        }
        MacAction::Pseudonymize => {
            let mut out = [0u8; 6];
            if keyed_fill(key, MAC_DOMAIN, addr, &mut out) {
                out[0] = (out[0] & !(MAC_GROUP_BIT | MAC_LOCAL_BIT))
                    | (first & MAC_GROUP_BIT)
                    | MAC_LOCAL_BIT;
                addr.copy_from_slice(&out);
                Masked::Yes
            } else {
                zero_mac(addr, flags);
                Masked::Fallback
            }
        }
    }
}

/// Keeps the first `keep_bits` bits of `addr` and takes the remaining bits
/// from `fill` (which must be at least as long as `addr`; extra bytes ignored).
pub(crate) fn apply_prefix(addr: &mut [u8], keep_bits: usize, fill: &[u8]) {
    for (i, (a, f)) in addr.iter_mut().zip(fill.iter()).enumerate() {
        let byte_start = i.saturating_mul(8);
        let keep_in_byte = keep_bits.saturating_sub(byte_start).min(8);
        let mask: u8 = if keep_in_byte == 0 {
            0
        } else {
            // keep_in_byte is 1..=8, so the shift is 0..=7.
            0xFF << (8 - keep_in_byte)
        };
        *a = (*a & mask) | (*f & !mask);
    }
}

/// Masks a 4-byte (IPv4) or 16-byte (IPv6) address in place.
pub(crate) fn ip(
    addr: &mut [u8],
    action: IpAction,
    domain: &[u8],
    key: Option<&PseudonymKey>,
) -> Masked {
    if addr.len() != 4 && addr.len() != MAX_ADDR_LEN {
        return Masked::No;
    }
    let bits = addr.len().saturating_mul(8);
    let (prefix, pseudonymize) = match action {
        IpAction::Keep => return Masked::No,
        IpAction::MaskToPrefix(p) => (p, false),
        IpAction::Pseudonymize { keep_prefix } => (keep_prefix, true),
    };
    let keep = usize::from(prefix).min(bits);
    if keep == bits {
        return Masked::No;
    }
    let mut buf = [0u8; MAX_ADDR_LEN];
    let Some(fill) = buf.get_mut(..addr.len()) else {
        return Masked::No;
    };
    let mut outcome = Masked::Yes;
    if pseudonymize && !keyed_fill(key, domain, addr, fill) {
        // `fill` is still all zeros: the host bits are zeroed instead.
        outcome = Masked::Fallback;
    }
    apply_prefix(addr, keep, fill);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pseudonym::IPV4_DOMAIN;

    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x12, 0x34, 0x56];

    #[test]
    fn mac_zero_all_with_and_without_flags() {
        let mut a = [0x03, 0x11, 0x22, 0x33, 0x44, 0x55]; // group + local bits set
        assert_eq!(mac(&mut a, MacAction::ZeroAll, true, None), Masked::Yes);
        assert_eq!(a, [0x03, 0, 0, 0, 0, 0]);
        let mut b = [0xAD, 0x11, 0x22, 0x33, 0x44, 0x55]; // 0xAD: group bit set, local bit clear
        assert_eq!(mac(&mut b, MacAction::ZeroAll, true, None), Masked::Yes);
        assert_eq!(b, [0x01, 0, 0, 0, 0, 0]);
        let mut c = [0x03, 0x11, 0x22, 0x33, 0x44, 0x55];
        mac(&mut c, MacAction::ZeroAll, false, None);
        assert_eq!(c, [0; 6]);
    }

    #[test]
    fn mac_keep_oui() {
        let mut a = MAC;
        assert_eq!(mac(&mut a, MacAction::KeepOui, true, None), Masked::Yes);
        assert_eq!(a, [0x02, 0x00, 0x00, 0, 0, 0]);
    }

    #[test]
    fn mac_keep_and_broadcast_untouched() {
        let mut a = MAC;
        assert_eq!(mac(&mut a, MacAction::Keep, true, None), Masked::No);
        assert_eq!(a, MAC);
        let mut b = [0xFF; 6];
        assert_eq!(mac(&mut b, MacAction::ZeroAll, false, None), Masked::No);
        assert_eq!(b, [0xFF; 6]);
    }

    #[test]
    fn mac_wrong_length_untouched() {
        let mut a = [1u8; 5];
        assert_eq!(mac(&mut a, MacAction::ZeroAll, false, None), Masked::No);
        assert_eq!(a, [1u8; 5]);
    }

    #[test]
    fn mac_pseudonymize_without_key_falls_back() {
        let mut a = [0x03, 0x11, 0x22, 0x33, 0x44, 0x55];
        assert_eq!(mac(&mut a, MacAction::Pseudonymize, true, None), Masked::Fallback);
        assert_eq!(a, [0x03, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn prefix_bits() {
        // 192.0.2.255 with /20 keeps 192.0.0000|xxxx -> 192.0.0.0.
        let mut a = [192, 0, 2, 255];
        apply_prefix(&mut a, 20, &[0; 4]);
        assert_eq!(a, [192, 0, 0, 0]);
        // /23 keeps 192.0.0000001|x: 2 = 0b0000_0010 -> 0b0000_0010.
        let mut b = [192, 0, 3, 255];
        apply_prefix(&mut b, 23, &[0; 4]);
        assert_eq!(b, [192, 0, 2, 0]);
        // Fill bits come from `fill` below the prefix.
        let mut c = [0xFF; 4];
        apply_prefix(&mut c, 4, &[0x00, 0xAA, 0xBB, 0xCC]);
        assert_eq!(c, [0xF0, 0xAA, 0xBB, 0xCC]);
    }

    #[test]
    fn ip_prefix_boundaries() {
        let orig = [198, 51, 100, 7];
        for (p, expect, outcome) in [
            (0u8, [0, 0, 0, 0], Masked::Yes),
            (1, [128, 0, 0, 0], Masked::Yes),
            (24, [198, 51, 100, 0], Masked::Yes),
            (31, [198, 51, 100, 6], Masked::Yes),
            (32, [198, 51, 100, 7], Masked::No),
            (33, [198, 51, 100, 7], Masked::No),
            (255, [198, 51, 100, 7], Masked::No),
        ] {
            let mut a = orig;
            assert_eq!(ip(&mut a, IpAction::MaskToPrefix(p), IPV4_DOMAIN, None), outcome, "/{p}");
            assert_eq!(a, expect, "/{p}");
        }
    }

    #[test]
    fn ipv6_prefix_48() {
        // 2001:db8:1:2::1 (RFC 3849 documentation prefix).
        let mut a = [0x20, 0x01, 0x0D, 0xB8, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(ip(&mut a, IpAction::MaskToPrefix(48), IPV4_DOMAIN, None), Masked::Yes);
        assert_eq!(a, [0x20, 0x01, 0x0D, 0xB8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn ip_keep_and_wrong_length() {
        let mut a = [1, 2, 3, 4];
        assert_eq!(ip(&mut a, IpAction::Keep, IPV4_DOMAIN, None), Masked::No);
        let mut b = [1, 2, 3];
        assert_eq!(ip(&mut b, IpAction::MaskToPrefix(0), IPV4_DOMAIN, None), Masked::No);
        assert_eq!(b, [1, 2, 3]);
    }

    #[test]
    fn ip_pseudonymize_without_key_zeroes_host_bits() {
        let mut a = [198, 51, 100, 7];
        let out = ip(&mut a, IpAction::Pseudonymize { keep_prefix: 16 }, IPV4_DOMAIN, None);
        assert_eq!(out, Masked::Fallback);
        assert_eq!(a, [198, 51, 0, 0]);
    }

    #[cfg(feature = "pseudonymize")]
    #[test]
    fn mac_pseudonym_flag_bits() {
        let key = PseudonymKey::new([9u8; 32]);
        for first in [0x00u8, 0x01, 0x02, 0x03] {
            let mut a = [first, 1, 2, 3, 4, 5];
            assert_eq!(mac(&mut a, MacAction::Pseudonymize, false, Some(&key)), Masked::Yes);
            assert_eq!(a[0] & 0x01, first & 0x01, "group bit kept");
            assert_eq!(a[0] & 0x02, 0x02, "local bit set");
        }
    }

    #[cfg(feature = "pseudonymize")]
    #[test]
    fn ip_pseudonym_keeps_prefix_and_is_deterministic() {
        let key = PseudonymKey::new([5u8; 32]);
        let mut a = [198, 51, 100, 7];
        let mut b = [198, 51, 100, 7];
        let act = IpAction::Pseudonymize { keep_prefix: 24 };
        assert_eq!(ip(&mut a, act, IPV4_DOMAIN, Some(&key)), Masked::Yes);
        ip(&mut b, act, IPV4_DOMAIN, Some(&key));
        assert_eq!(a, b);
        assert_eq!(&a[..3], &[198, 51, 100]);
    }
}
