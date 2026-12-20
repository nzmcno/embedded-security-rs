//! Neighbor Discovery message reader (RFC 4861 §4.1-§4.5) and option
//! framing (§4.6).

use core::fmt;
use core::net::Ipv6Addr;

use crate::error::Error;
use crate::option::{NdOption, OPT_SOURCE_LINK_LAYER};

/// ICMPv6 type of a Router Solicitation.
pub const TYPE_ROUTER_SOLICITATION: u8 = 133;
/// ICMPv6 type of a Router Advertisement.
pub const TYPE_ROUTER_ADVERTISEMENT: u8 = 134;
/// ICMPv6 type of a Neighbor Solicitation.
pub const TYPE_NEIGHBOR_SOLICITATION: u8 = 135;
/// ICMPv6 type of a Neighbor Advertisement.
pub const TYPE_NEIGHBOR_ADVERTISEMENT: u8 = 136;
/// ICMPv6 type of a Redirect.
pub const TYPE_REDIRECT: u8 = 137;

/// Neighbor Discovery message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MessageType {
    /// Router Solicitation (133).
    RouterSolicitation,
    /// Router Advertisement (134).
    RouterAdvertisement,
    /// Neighbor Solicitation (135).
    NeighborSolicitation,
    /// Neighbor Advertisement (136).
    NeighborAdvertisement,
    /// Redirect (137).
    Redirect,
}

impl MessageType {
    /// Maps an ICMPv6 type to a Neighbor Discovery message type.
    #[must_use]
    pub const fn from_icmp_type(icmp_type: u8) -> Option<Self> {
        match icmp_type {
            TYPE_ROUTER_SOLICITATION => Some(Self::RouterSolicitation),
            TYPE_ROUTER_ADVERTISEMENT => Some(Self::RouterAdvertisement),
            TYPE_NEIGHBOR_SOLICITATION => Some(Self::NeighborSolicitation),
            TYPE_NEIGHBOR_ADVERTISEMENT => Some(Self::NeighborAdvertisement),
            TYPE_REDIRECT => Some(Self::Redirect),
            _ => None,
        }
    }

    /// ICMPv6 type value.
    #[must_use]
    pub const fn icmp_type(self) -> u8 {
        match self {
            Self::RouterSolicitation => TYPE_ROUTER_SOLICITATION,
            Self::RouterAdvertisement => TYPE_ROUTER_ADVERTISEMENT,
            Self::NeighborSolicitation => TYPE_NEIGHBOR_SOLICITATION,
            Self::NeighborAdvertisement => TYPE_NEIGHBOR_ADVERTISEMENT,
            Self::Redirect => TYPE_REDIRECT,
        }
    }

    /// Length of the fixed part (ICMPv6 header included); options start
    /// here. These are also the RFC 4861 minimum ICMP lengths (§6.1.1 8,
    /// §6.1.2 16, §7.1.1 24, §7.1.2 24, §8.1 40).
    #[must_use]
    pub const fn fixed_len(self) -> usize {
        match self {
            Self::RouterSolicitation => 8,
            Self::RouterAdvertisement => 16,
            Self::NeighborSolicitation | Self::NeighborAdvertisement => 24,
            Self::Redirect => 40,
        }
    }
}

impl fmt::Display for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RouterSolicitation => "router solicitation",
            Self::RouterAdvertisement => "router advertisement",
            Self::NeighborSolicitation => "neighbor solicitation",
            Self::NeighborAdvertisement => "neighbor advertisement",
            Self::Redirect => "redirect",
        })
    }
}

/// Router preference (RFC 4191 §2.1/§2.2): 2-bit field `01` high, `00`
/// medium, `11` low, `10` reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouterPreference {
    /// `01`.
    High,
    /// `00` (default).
    Medium,
    /// `11`.
    Low,
    /// `10`: must not be sent; an RA receiver treats it as medium, a Route
    /// Information receiver ignores the option.
    Reserved,
}

impl RouterPreference {
    /// Decodes the two low bits of `bits`.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b01 => Self::High,
            0b00 => Self::Medium,
            0b11 => Self::Low,
            _ => Self::Reserved,
        }
    }

    /// Preference as a receiver applies it in a Router Advertisement header
    /// (RFC 4191 §2.2: reserved is treated as medium).
    #[must_use]
    pub const fn effective(self) -> Self {
        match self {
            Self::Reserved => Self::Medium,
            other => other,
        }
    }
}

/// Fixed fields of a Router Advertisement (RFC 4861 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouterAdvertisement {
    /// Cur Hop Limit; `0` means unspecified by this router.
    pub cur_hop_limit: u8,
    /// The flags octet as received (M, O, H, Prf, P, reserved).
    pub raw_flags: u8,
    /// M: addresses are available via DHCPv6.
    pub managed: bool,
    /// O: other configuration is available via DHCPv6.
    pub other: bool,
    /// H: home agent (RFC 6275 §7.1).
    pub home_agent: bool,
    /// Default router preference as received (RFC 4191 §2.2).
    pub preference: RouterPreference,
    /// P: proxied (RFC 4389 §4.1.3.3).
    pub proxy: bool,
    /// Router Lifetime in seconds; `0` means "not a default router".
    pub router_lifetime_s: u16,
    /// Reachable Time in milliseconds; `0` means unspecified.
    pub reachable_time_ms: u32,
    /// Retrans Timer in milliseconds; `0` means unspecified.
    pub retrans_timer_ms: u32,
}

/// Fixed fields of a Neighbor Advertisement (RFC 4861 §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NeighborAdvertisement {
    /// R: the sender is a router.
    pub router: bool,
    /// S: sent in response to a Neighbor Solicitation.
    pub solicited: bool,
    /// O: should override an existing cache entry.
    pub override_flag: bool,
    /// Target Address.
    pub target: Ipv6Addr,
}

/// Type-specific fixed fields of a Neighbor Discovery message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NdpBody {
    /// Router Solicitation (no fixed fields besides reserved).
    RouterSolicitation,
    /// Router Advertisement.
    RouterAdvertisement(RouterAdvertisement),
    /// Neighbor Solicitation.
    NeighborSolicitation {
        /// Target Address.
        target: Ipv6Addr,
    },
    /// Neighbor Advertisement.
    NeighborAdvertisement(NeighborAdvertisement),
    /// Redirect (RFC 4861 §4.5).
    Redirect {
        /// Better first-hop node.
        target: Ipv6Addr,
        /// Destination being redirected.
        destination: Ipv6Addr,
    },
}

impl NdpBody {
    /// Message type of this body.
    #[must_use]
    pub const fn message_type(&self) -> MessageType {
        match self {
            Self::RouterSolicitation => MessageType::RouterSolicitation,
            Self::RouterAdvertisement(_) => MessageType::RouterAdvertisement,
            Self::NeighborSolicitation { .. } => MessageType::NeighborSolicitation,
            Self::NeighborAdvertisement(_) => MessageType::NeighborAdvertisement,
            Self::Redirect { .. } => MessageType::Redirect,
        }
    }
}

/// A parsed Neighbor Discovery message borrowing the supplied bytes.
///
/// Option framing (non-zero lengths, no overrun) has been validated; option
/// contents are decoded lazily with [`RawOption::decode`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NdpMessage<'a> {
    /// ICMPv6 code (must be 0; checked by [`validate`](fn@crate::validate)).
    pub code: u8,
    /// Checksum field as received.
    pub checksum: u16,
    /// Type-specific fixed fields.
    pub body: NdpBody,
    raw: &'a [u8],
    options: &'a [u8],
    option_count: u16,
}

impl<'a> NdpMessage<'a> {
    /// Message type.
    #[must_use]
    pub const fn message_type(&self) -> MessageType {
        self.body.message_type()
    }

    /// The whole ICMPv6 message as supplied (for checksum verification).
    #[must_use]
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// Iterator over the options, in order.
    #[must_use]
    pub const fn options(&self) -> Options<'a> {
        Options { rest: self.options }
    }

    /// Number of options (framing validated by [`parse_ndp`]).
    #[must_use]
    pub const fn option_count(&self) -> u16 {
        self.option_count
    }

    /// Returns `true` if a Source Link-Layer Address option is present.
    #[must_use]
    pub fn has_source_link_layer_option(&self) -> bool {
        self.options().any(|o| o.option_type() == OPT_SOURCE_LINK_LAYER)
    }
}

impl fmt::Debug for NdpMessage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NdpMessage")
            .field("code", &self.code)
            .field("checksum", &self.checksum)
            .field("body", &self.body)
            .field("len", &self.raw.len())
            .field("option_count", &self.option_count)
            .finish()
    }
}

/// One option as framed on the wire (type, length in 8-octet units, data).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RawOption<'a> {
    option_type: u8,
    length: u8,
    data: &'a [u8],
}

impl<'a> RawOption<'a> {
    /// Option type.
    #[must_use]
    pub const fn option_type(&self) -> u8 {
        self.option_type
    }

    /// Length field (units of 8 octets, including type and length octets).
    #[must_use]
    pub const fn length(&self) -> u8 {
        self.length
    }

    /// Option bytes after the type and length octets (`8 × length − 2`).
    #[must_use]
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Decodes the option, validating its length and contents.
    ///
    /// # Errors
    ///
    /// Option-specific errors, see [`NdOption`].
    pub fn decode(&self) -> Result<NdOption<'a>, Error> {
        NdOption::decode(self.option_type, self.length, self.data)
    }
}

impl fmt::Debug for RawOption<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawOption")
            .field("option_type", &self.option_type)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

/// Iterator over options whose framing was validated by [`parse_ndp`].
/// Stops at the end of the message (or, defensively, at a framing error).
#[derive(Clone)]
pub struct Options<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Options<'a> {
    type Item = RawOption<'a>;

    fn next(&mut self) -> Option<RawOption<'a>> {
        match next_option(self.rest) {
            Ok(Some((option, tail))) => {
                self.rest = tail;
                Some(option)
            }
            Ok(None) | Err(_) => {
                self.rest = &[];
                None
            }
        }
    }
}

impl fmt::Debug for Options<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("remaining_len", &self.rest.len())
            .finish()
    }
}

/// Splits the next option off `bytes`. `Ok(None)` at the end.
fn next_option(bytes: &[u8]) -> Result<Option<(RawOption<'_>, &[u8])>, Error> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let Some(&[option_type, length]) = bytes.first_chunk::<2>() else {
        // A single trailing octet cannot hold an option header.
        return Err(Error::OptionOverrun(bytes.first().copied().unwrap_or(0)));
    };
    if length == 0 {
        return Err(Error::ZeroLengthOption(option_type));
    }
    let total = usize::from(length) * 8;
    let Some((option, tail)) = bytes.split_at_checked(total) else {
        return Err(Error::OptionOverrun(option_type));
    };
    let data = option.get(2..).unwrap_or(&[]);
    Ok(Some((
        RawOption {
            option_type,
            length,
            data,
        },
        tail,
    )))
}

/// Validates option framing; returns the option count (saturating).
fn check_options(mut bytes: &[u8]) -> Result<u16, Error> {
    let mut count: u16 = 0;
    // Each option consumes at least 8 octets, so this loop runs at most
    // len / 8 + 1 times.
    while let Some((_, tail)) = next_option(bytes)? {
        count = count.saturating_add(1);
        bytes = tail;
    }
    Ok(count)
}

pub(crate) fn be16(bytes: &[u8], at: usize) -> Result<u16, Error> {
    let end = at.checked_add(2).ok_or(Error::Truncated)?;
    let chunk = bytes.get(at..end).ok_or(Error::Truncated)?;
    let arr: [u8; 2] = chunk.try_into().map_err(|_| Error::Truncated)?;
    Ok(u16::from_be_bytes(arr))
}

pub(crate) fn be32(bytes: &[u8], at: usize) -> Result<u32, Error> {
    let end = at.checked_add(4).ok_or(Error::Truncated)?;
    let chunk = bytes.get(at..end).ok_or(Error::Truncated)?;
    let arr: [u8; 4] = chunk.try_into().map_err(|_| Error::Truncated)?;
    Ok(u32::from_be_bytes(arr))
}

pub(crate) fn ipv6_at(bytes: &[u8], at: usize) -> Result<Ipv6Addr, Error> {
    let end = at.checked_add(16).ok_or(Error::Truncated)?;
    let chunk = bytes.get(at..end).ok_or(Error::Truncated)?;
    let arr: [u8; 16] = chunk.try_into().map_err(|_| Error::Truncated)?;
    Ok(Ipv6Addr::from(arr))
}

pub(crate) fn byte_at(bytes: &[u8], at: usize) -> Result<u8, Error> {
    bytes.get(at).copied().ok_or(Error::Truncated)
}

/// Parses a Neighbor Discovery message from a complete ICMPv6 message
/// (starting at the ICMPv6 type octet, ending where the IPv6 payload ends).
///
/// Checks: ICMPv6 type 133..=137, the RFC 4861 minimum length for the type,
/// and option framing (no zero-length option, no overrun). The code, hop
/// limit, checksum and address rules are checked by
/// [`validate`](fn@crate::validate), which needs IPv6 header metadata.
///
/// # Errors
///
/// [`Error::Truncated`], [`Error::NotNeighborDiscovery`],
/// [`Error::ZeroLengthOption`], [`Error::OptionOverrun`].
pub fn parse_ndp(icmp: &[u8]) -> Result<NdpMessage<'_>, Error> {
    let icmp_type = byte_at(icmp, 0)?;
    let message_type =
        MessageType::from_icmp_type(icmp_type).ok_or(Error::NotNeighborDiscovery(icmp_type))?;
    let Some((fixed, options)) = icmp.split_at_checked(message_type.fixed_len()) else {
        return Err(Error::Truncated);
    };
    let code = byte_at(fixed, 1)?;
    let checksum = be16(fixed, 2)?;
    let body = match message_type {
        MessageType::RouterSolicitation => NdpBody::RouterSolicitation,
        MessageType::RouterAdvertisement => {
            let raw_flags = byte_at(fixed, 5)?;
            NdpBody::RouterAdvertisement(RouterAdvertisement {
                cur_hop_limit: byte_at(fixed, 4)?,
                raw_flags,
                managed: raw_flags & 0x80 != 0,
                other: raw_flags & 0x40 != 0,
                home_agent: raw_flags & 0x20 != 0,
                preference: RouterPreference::from_bits(raw_flags >> 3),
                proxy: raw_flags & 0x04 != 0,
                router_lifetime_s: be16(fixed, 6)?,
                reachable_time_ms: be32(fixed, 8)?,
                retrans_timer_ms: be32(fixed, 12)?,
            })
        }
        MessageType::NeighborSolicitation => NdpBody::NeighborSolicitation {
            target: ipv6_at(fixed, 8)?,
        },
        MessageType::NeighborAdvertisement => {
            let flags = byte_at(fixed, 4)?;
            NdpBody::NeighborAdvertisement(NeighborAdvertisement {
                router: flags & 0x80 != 0,
                solicited: flags & 0x40 != 0,
                override_flag: flags & 0x20 != 0,
                target: ipv6_at(fixed, 8)?,
            })
        }
        MessageType::Redirect => NdpBody::Redirect {
            target: ipv6_at(fixed, 8)?,
            destination: ipv6_at(fixed, 24)?,
        },
    };
    let option_count = check_options(options)?;
    Ok(NdpMessage {
        code,
        checksum,
        body,
        raw: icmp,
        options,
        option_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preference_bits() {
        assert_eq!(RouterPreference::from_bits(0b01), RouterPreference::High);
        assert_eq!(RouterPreference::from_bits(0b00), RouterPreference::Medium);
        assert_eq!(RouterPreference::from_bits(0b11), RouterPreference::Low);
        assert_eq!(RouterPreference::from_bits(0b10), RouterPreference::Reserved);
        assert_eq!(RouterPreference::Reserved.effective(), RouterPreference::Medium);
        assert_eq!(RouterPreference::Low.effective(), RouterPreference::Low);
        // Only the two low bits matter.
        assert_eq!(RouterPreference::from_bits(0xFD), RouterPreference::High);
    }

    #[test]
    fn message_type_mapping() {
        for t in 133..=137_u8 {
            let m = MessageType::from_icmp_type(t).unwrap_or_else(|| unreachable!());
            assert_eq!(m.icmp_type(), t);
        }
        assert!(MessageType::from_icmp_type(128).is_none());
        assert!(MessageType::from_icmp_type(138).is_none());
    }

    #[test]
    fn option_framing() {
        // two options: type 1 len 1, type 99 len 2
        let mut bytes = [0_u8; 24];
        bytes[0] = 1;
        bytes[1] = 1;
        bytes[8] = 99;
        bytes[9] = 2;
        assert_eq!(check_options(&bytes), Ok(2));
        assert_eq!(check_options(&[]), Ok(0));
        assert_eq!(check_options(&bytes[..23]), Err(Error::OptionOverrun(99)));
        assert_eq!(check_options(&bytes[..9]), Err(Error::OptionOverrun(99)));
        assert_eq!(check_options(&[5, 0, 0, 0, 0, 0, 0, 0]), Err(Error::ZeroLengthOption(5)));
        assert_eq!(check_options(&[7]), Err(Error::OptionOverrun(7)));
    }

    #[test]
    fn options_iterator_stops_defensively() {
        let it = Options {
            rest: &[1, 0, 0, 0],
        };
        assert_eq!(it.count(), 0);
    }
}
