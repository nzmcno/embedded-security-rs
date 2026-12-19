//! Caller-supplied redaction policy.

/// What to do with a 48-bit MAC address (Ethernet, ARP, 802.11 address fields).
///
/// The all-ones broadcast address `ff:ff:ff:ff:ff:ff` is never modified: it
/// identifies nobody and keeps frames analysable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MacAction {
    /// Leave the address unchanged.
    Keep,
    /// Zero all six octets (optionally keeping the I/G and U/L bits, see
    /// [`RedactionPolicy::preserve_mac_flag_bits`]).
    ZeroAll,
    /// Keep the first three octets (OUI or, for locally administered
    /// addresses, three random-looking octets) and zero the last three.
    KeepOui,
    /// Replace with a keyed pseudonym (HMAC-SHA256, first 6 octets) that keeps
    /// the original I/G (group) bit and sets the U/L (locally administered)
    /// bit. Requires a key (feature `pseudonymize`); without one the address
    /// is zeroed as in [`MacAction::ZeroAll`] and the fallback is counted.
    Pseudonymize,
}

/// What to do with an IPv4 or IPv6 address.
///
/// Prefix lengths larger than the address size are clamped (e.g. `/40` on
/// IPv4 keeps the whole address).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IpAction {
    /// Leave the address unchanged.
    Keep,
    /// Keep the first `n` bits and zero the rest (`MaskToPrefix(0)` zeroes
    /// the whole address).
    MaskToPrefix(u8),
    /// Keep the first `keep_prefix` bits and replace the remaining bits with
    /// bits of HMAC-SHA256(key, domain || address). Not prefix-preserving for
    /// the replaced part. Without a key the replaced bits are zeroed and the
    /// fallback is counted.
    Pseudonymize {
        /// Number of leading bits copied verbatim.
        keep_prefix: u8,
    },
}

/// What to do with bytes after the last recognised header (transport payload,
/// 802.11 frame body, ARP padding).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PayloadAction {
    /// Keep payload bytes unchanged.
    Keep,
    /// Overwrite payload bytes with zeros; the frame keeps its length.
    Zero,
    /// Cut the frame after the last recognised header.
    Truncate,
}

/// What to do with bytes the walker could not classify (truncated or
/// malformed headers, unsupported protocols). There is deliberately no "keep"
/// option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FallbackAction {
    /// Cut the frame where parsing stopped.
    Truncate,
    /// Overwrite everything from where parsing stopped with zeros.
    Zero,
    /// Zero the whole frame and report a new length of 0.
    Drop,
}

/// Redaction policy. Construct with [`RedactionPolicy::strict`],
/// [`RedactionPolicy::network_prefixes`] or [`RedactionPolicy::pseudonymous`]
/// and adjust fields as needed.
///
/// Checksums: masking addresses invalidates the IPv4 header checksum and the
/// TCP/UDP checksums (which cover a pseudo-header containing the addresses);
/// truncation and zeroing invalidate TCP/UDP checksums and make IP/UDP length
/// fields disagree with the stored bytes. This crate can recompute the IPv4
/// header checksum and zero the UDP checksum over IPv4 ("no checksum",
/// RFC 768); it never recomputes TCP or UDP checksums, and never zeroes the UDP
/// checksum over IPv6, where it is mandatory (RFC 8200 §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RedactionPolicy {
    /// Action for every MAC address field.
    pub mac: MacAction,
    /// With [`MacAction::ZeroAll`] (and the keyless fallback of
    /// [`MacAction::Pseudonymize`]), keep the I/G (bit 0) and U/L (bit 1) bits
    /// of the first octet so unicast/multicast and global/local remain visible.
    pub preserve_mac_flag_bits: bool,
    /// Action for IPv4 addresses (IPv4 header and ARP).
    pub ipv4: IpAction,
    /// Action for IPv6 addresses.
    pub ipv6: IpAction,
    /// Action for payload bytes.
    pub payload: PayloadAction,
    /// Action for bytes that could not be classified.
    pub unparsed: FallbackAction,
    /// Recompute the IPv4 header checksum after the header was modified.
    pub recompute_ipv4_checksum: bool,
    /// Set the UDP checksum of UDP-over-IPv4 datagrams to zero.
    pub zero_udp_checksum_ipv4: bool,
}

impl RedactionPolicy {
    /// Removes every identifier and payload: MACs zeroed (flag bits kept),
    /// IPv4/IPv6 addresses zeroed, payload truncated, unparsed bytes
    /// truncated, IPv4 header checksum recomputed, UDP/IPv4 checksum zeroed.
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            mac: MacAction::ZeroAll,
            preserve_mac_flag_bits: true,
            ipv4: IpAction::MaskToPrefix(0),
            ipv6: IpAction::MaskToPrefix(0),
            payload: PayloadAction::Truncate,
            unparsed: FallbackAction::Truncate,
            recompute_ipv4_checksum: true,
            zero_udp_checksum_ipv4: true,
        }
    }

    /// Keeps network-level structure: MAC OUI, IPv4 `/24`, IPv6 `/48`;
    /// payload and unparsed bytes truncated; checksums handled as in
    /// [`RedactionPolicy::strict`].
    #[must_use]
    pub const fn network_prefixes() -> Self {
        Self {
            mac: MacAction::KeepOui,
            ipv4: IpAction::MaskToPrefix(24),
            ipv6: IpAction::MaskToPrefix(48),
            ..Self::strict()
        }
    }

    /// Keyed pseudonyms for all addresses (no prefix kept), payload and
    /// unparsed bytes truncated. Needs a key; see [`MacAction::Pseudonymize`].
    #[must_use]
    pub const fn pseudonymous() -> Self {
        Self {
            mac: MacAction::Pseudonymize,
            ipv4: IpAction::Pseudonymize { keep_prefix: 0 },
            ipv6: IpAction::Pseudonymize { keep_prefix: 0 },
            ..Self::strict()
        }
    }
}

impl Default for RedactionPolicy {
    /// Same as [`RedactionPolicy::strict`].
    fn default() -> Self {
        Self::strict()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_strict() {
        assert_eq!(RedactionPolicy::default(), RedactionPolicy::strict());
    }

    #[test]
    fn presets_differ_only_in_address_actions() {
        let s = RedactionPolicy::strict();
        let n = RedactionPolicy::network_prefixes();
        let p = RedactionPolicy::pseudonymous();
        assert_eq!(n.payload, s.payload);
        assert_eq!(p.unparsed, s.unparsed);
        assert_eq!(n.mac, MacAction::KeepOui);
        assert_eq!(p.ipv6, IpAction::Pseudonymize { keep_prefix: 0 });
    }
}
