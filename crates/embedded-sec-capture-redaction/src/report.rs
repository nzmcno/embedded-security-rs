//! Redaction results.

use core::fmt;

/// Protocol layer named in an [`Unparsed`] note.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Layer {
    /// Radiotap header.
    Radiotap,
    /// IEEE 802.11 MAC header.
    Ieee80211,
    /// LLC/SNAP header inside an 802.11 data frame.
    Llc,
    /// Ethernet II header.
    Ethernet,
    /// IEEE 802.1Q / 802.1ad VLAN tag.
    Vlan,
    /// ARP packet.
    Arp,
    /// Raw IP (version nibble dispatch).
    Ip,
    /// IPv4 header.
    Ipv4,
    /// IPv6 fixed header.
    Ipv6,
    /// IPv6 extension header.
    Ipv6Extension,
    /// TCP header.
    Tcp,
    /// UDP header.
    Udp,
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Radiotap => "radiotap",
            Self::Ieee80211 => "ieee 802.11",
            Self::Llc => "llc/snap",
            Self::Ethernet => "ethernet",
            Self::Vlan => "vlan",
            Self::Arp => "arp",
            Self::Ip => "ip",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Ipv6Extension => "ipv6 extension header",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

/// Why the walker stopped classifying bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UnparsedReason {
    /// The header of [`Unparsed::layer`] is incomplete.
    Truncated,
    /// A field of [`Unparsed::layer`] is invalid (e.g. version, header length).
    Malformed,
    /// The content carried by [`Unparsed::layer`] is not supported (unknown
    /// EtherType or IP protocol, ICMP, non-first fragment, IPv6 routing or
    /// destination options, 802.11 A-MSDU or extension frames, ...).
    Unsupported,
}

impl fmt::Display for UnparsedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated",
            Self::Malformed => "malformed",
            Self::Unsupported => "unsupported",
        })
    }
}

/// Where and why classification stopped. Every byte from `offset` on was
/// handled by [`RedactionPolicy::unparsed`](crate::RedactionPolicy::unparsed).
///
/// Produced only by the redactor and read through its public fields; it is
/// `#[non_exhaustive]` so fields can be added without a breaking change
/// (other crates cannot build it with a struct literal and must use `..`
/// when destructuring).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Unparsed {
    /// Layer concerned.
    pub layer: Layer,
    /// Reason.
    pub reason: UnparsedReason,
    /// Byte offset in the original frame where the fallback started.
    pub offset: usize,
}

impl fmt::Display for Unparsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} at offset {}", self.layer, self.reason, self.offset)
    }
}

/// What a redaction call changed. Contains counts and offsets only, never
/// frame bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct RedactionReport {
    /// Frame length before redaction.
    pub original_len: usize,
    /// Valid length after redaction: use `&frame[..new_len]`.
    pub new_len: usize,
    /// MAC address fields masked or pseudonymised (broadcast and `Keep` excluded).
    pub mac_addresses_masked: u16,
    /// IP address fields masked or pseudonymised (`Keep` and full-length
    /// prefixes excluded).
    pub ip_addresses_masked: u16,
    /// Bytes overwritten with zeros in payload, fallback and IPv4 option
    /// regions (address bytes are not included).
    pub bytes_zeroed: usize,
    /// IPv4 header checksums recomputed.
    pub ipv4_checksums_recomputed: u8,
    /// UDP checksums set to zero.
    pub udp_checksums_zeroed: u8,
    /// `Pseudonymize` actions that fell back to zeroing because no key was
    /// available.
    pub pseudonymize_fallbacks: u16,
    /// Set when part of the frame could not be classified.
    pub unparsed: Option<Unparsed>,
}

impl RedactionReport {
    pub(crate) const fn new(len: usize) -> Self {
        Self {
            original_len: len,
            new_len: len,
            mac_addresses_masked: 0,
            ip_addresses_masked: 0,
            bytes_zeroed: 0,
            ipv4_checksums_recomputed: 0,
            udp_checksums_zeroed: 0,
            pseudonymize_fallbacks: 0,
            unparsed: None,
        }
    }

    /// Bytes cut from the end of the frame.
    #[must_use]
    pub const fn bytes_removed(&self) -> usize {
        self.original_len.saturating_sub(self.new_len)
    }

    /// `true` if every byte of the frame was classified.
    #[must_use]
    pub const fn is_fully_parsed(&self) -> bool {
        self.unparsed.is_none()
    }
}
