//! Typed decoding of Neighbor Discovery options.
//!
//! Sources (cited, paraphrased): RFC 4861 §4.6 (SLLA/TLLA 1/2, Prefix
//! Information 3, Redirected Header 4, MTU 5), RFC 4191 §2.3 (Route
//! Information 24), RFC 8106 §5.1/§5.2 (RDNSS 25, DNSSL 31), RFC 8910 §2.3
//! (Captive Portal 37), RFC 8781 §4 (PREF64 38).

use core::fmt;
use core::net::Ipv6Addr;
use core::slice::ChunksExact;

use crate::addr::Ipv6Prefix;
use crate::error::Error;
use crate::mac::MacAddr;
use crate::message::{be16, be32, byte_at, ipv6_at, RouterPreference};

/// Source Link-Layer Address option type.
pub const OPT_SOURCE_LINK_LAYER: u8 = 1;
/// Target Link-Layer Address option type.
pub const OPT_TARGET_LINK_LAYER: u8 = 2;
/// Prefix Information option type.
pub const OPT_PREFIX_INFORMATION: u8 = 3;
/// Redirected Header option type.
pub const OPT_REDIRECTED_HEADER: u8 = 4;
/// MTU option type.
pub const OPT_MTU: u8 = 5;
/// Route Information option type (RFC 4191).
pub const OPT_ROUTE_INFORMATION: u8 = 24;
/// Recursive DNS Server option type (RFC 8106).
pub const OPT_RDNSS: u8 = 25;
/// DNS Search List option type (RFC 8106).
pub const OPT_DNSSL: u8 = 31;
/// Captive-Portal option type (RFC 8910).
pub const OPT_CAPTIVE_PORTAL: u8 = 37;
/// PREF64 option type (RFC 8781).
pub const OPT_PREF64: u8 = 38;

/// Lifetime value meaning "infinity" (all ones).
pub const INFINITE_LIFETIME: u32 = 0xFFFF_FFFF;

/// Maximum DNS name length on the wire, length octets included (RFC 1035 §2.3.4).
pub const MAX_DOMAIN_NAME_LEN: usize = 255;
/// Maximum DNS label length (RFC 1035 §2.3.4).
pub const MAX_LABEL_LEN: u8 = 63;

/// Link-layer address carried in an SLLA/TLLA option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkLayerAddr {
    /// Length 1 (8 octets): a 48-bit IEEE 802 address (RFC 2464 §8).
    Ethernet(MacAddr),
    /// Another link type; only the address length in octets is kept.
    Other {
        /// Address field length in octets (option length × 8 − 2).
        len: u16,
    },
}

impl LinkLayerAddr {
    /// The MAC address for Ethernet-style options.
    #[must_use]
    pub const fn mac(&self) -> Option<MacAddr> {
        match self {
            Self::Ethernet(m) => Some(*m),
            Self::Other { .. } => None,
        }
    }
}

/// Prefix Information option (RFC 4861 §4.6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PrefixInformation {
    /// Prefix (bits after the prefix length cleared).
    pub prefix: Ipv6Prefix,
    /// L: on-link.
    pub on_link: bool,
    /// A: usable for stateless address autoconfiguration.
    pub autonomous: bool,
    /// R: the prefix field holds the router's address (RFC 6275 §7.2).
    pub router_address: bool,
    /// Valid Lifetime in seconds ([`INFINITE_LIFETIME`] = infinity).
    pub valid_lifetime_s: u32,
    /// Preferred Lifetime in seconds ([`INFINITE_LIFETIME`] = infinity).
    pub preferred_lifetime_s: u32,
}

impl PrefixInformation {
    /// RFC 4862 §5.5.3 (c): a preferred lifetime greater than the valid
    /// lifetime makes the option invalid for SLAAC.
    #[must_use]
    pub const fn preferred_exceeds_valid(&self) -> bool {
        self.preferred_lifetime_s > self.valid_lifetime_s
    }
}

/// Route Information option (RFC 4191 §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouteInformation {
    /// Route prefix (bits after the prefix length cleared).
    pub prefix: Ipv6Prefix,
    /// Route preference (never [`RouterPreference::Reserved`]: decoding
    /// fails with [`Error::ReservedRoutePreference`]).
    pub preference: RouterPreference,
    /// Route Lifetime in seconds ([`INFINITE_LIFETIME`] = infinity).
    pub lifetime_s: u32,
}

/// Recursive DNS Server option (RFC 8106 §5.1).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rdnss<'a> {
    lifetime_s: u32,
    addrs: &'a [u8],
}

impl<'a> Rdnss<'a> {
    /// Lifetime in seconds; `0` means the servers must no longer be used.
    #[must_use]
    pub const fn lifetime_s(&self) -> u32 {
        self.lifetime_s
    }

    /// Number of server addresses (at least 1).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.addrs.len() / 16
    }

    /// Always `false` for a decoded option (length ≥ 3 guarantees one address).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.addrs.len() < 16
    }

    /// Server addresses in order.
    #[must_use]
    pub fn addresses(&self) -> AddrIter<'a> {
        AddrIter(self.addrs.chunks_exact(16))
    }
}

impl fmt::Debug for Rdnss<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rdnss")
            .field("lifetime_s", &self.lifetime_s)
            .field("addresses", &AddrListDebug(*self))
            .finish()
    }
}

struct AddrListDebug<'a>(Rdnss<'a>);

impl fmt::Debug for AddrListDebug<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.0.addresses()).finish()
    }
}

/// Iterator over IPv6 addresses packed in 16-octet chunks.
#[derive(Debug, Clone)]
pub struct AddrIter<'a>(ChunksExact<'a, u8>);

impl Iterator for AddrIter<'_> {
    type Item = Ipv6Addr;

    fn next(&mut self) -> Option<Ipv6Addr> {
        let chunk = self.0.next()?;
        let arr: [u8; 16] = chunk.try_into().ok()?;
        Some(Ipv6Addr::from(arr))
    }
}

/// DNS Search List option (RFC 8106 §5.2).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Dnssl<'a> {
    lifetime_s: u32,
    names: &'a [u8],
}

impl<'a> Dnssl<'a> {
    /// Lifetime in seconds; `0` means the names must no longer be used.
    #[must_use]
    pub const fn lifetime_s(&self) -> u32 {
        self.lifetime_s
    }

    /// Lazy, bounded iterator over the domain names. Yields an error and
    /// stops at the first malformed name or non-zero padding.
    #[must_use]
    pub const fn names(&self) -> DomainNames<'a> {
        DomainNames {
            rest: self.names,
            done: false,
        }
    }

    /// Validates every name and the padding; returns the name count.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidDomainName`] or [`Error::NonZeroPadding`].
    pub fn validate(&self) -> Result<usize, Error> {
        let mut count = 0_usize;
        for name in self.names() {
            name?;
            count = count.saturating_add(1);
        }
        Ok(count)
    }
}

impl fmt::Debug for Dnssl<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dnssl")
            .field("lifetime_s", &self.lifetime_s)
            .field("names_len", &self.names.len())
            .finish_non_exhaustive()
    }
}

/// Iterator over DNSSL domain names (uncompressed RFC 1035 wire format).
#[derive(Clone)]
pub struct DomainNames<'a> {
    rest: &'a [u8],
    done: bool,
}

impl<'a> DomainNames<'a> {
    fn fail(&mut self, error: Error) -> Option<Result<DomainName<'a>, Error>> {
        self.done = true;
        self.rest = &[];
        Some(Err(error))
    }
}

impl<'a> Iterator for DomainNames<'a> {
    type Item = Result<DomainName<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let rest = self.rest;
        let Some(&first) = rest.first() else {
            self.done = true;
            return None;
        };
        if first == 0 {
            // Start of padding: every remaining octet must be zero.
            self.done = true;
            self.rest = &[];
            if rest.iter().all(|&b| b == 0) {
                return None;
            }
            return Some(Err(Error::NonZeroPadding));
        }
        // Walk labels; each step consumes >= 2 octets, bounded by 255.
        let mut pos = 0_usize;
        loop {
            let Some(&label_len) = rest.get(pos) else {
                return self.fail(Error::InvalidDomainName);
            };
            if label_len == 0 {
                pos += 1;
                break;
            }
            if label_len > MAX_LABEL_LEN {
                return self.fail(Error::InvalidDomainName);
            }
            pos = pos + 1 + usize::from(label_len);
            if pos >= MAX_DOMAIN_NAME_LEN {
                // No room left for the terminating zero octet.
                return self.fail(Error::InvalidDomainName);
            }
        }
        let Some((wire, tail)) = rest.split_at_checked(pos) else {
            return self.fail(Error::InvalidDomainName);
        };
        self.rest = tail;
        Some(Ok(DomainName { wire }))
    }
}

impl fmt::Debug for DomainNames<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainNames")
            .field("remaining_len", &self.rest.len())
            .finish()
    }
}

/// One validated domain name in wire format (labels and terminating zero).
///
/// `Debug` shows only the length: search domains can reveal the operator's
/// internal naming.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DomainName<'a> {
    wire: &'a [u8],
}

impl<'a> DomainName<'a> {
    /// Wire bytes, including length octets and the terminating zero.
    #[must_use]
    pub const fn wire(&self) -> &'a [u8] {
        self.wire
    }

    /// Iterator over the label byte strings.
    #[must_use]
    pub const fn labels(&self) -> Labels<'a> {
        Labels { rest: self.wire }
    }

    /// Length of the dotted text form (labels joined by `.`, no trailing dot).
    #[must_use]
    pub fn dotted_len(&self) -> usize {
        let mut len = 0_usize;
        for (i, label) in self.labels().enumerate() {
            if i > 0 {
                len = len.saturating_add(1);
            }
            len = len.saturating_add(label.len());
        }
        len
    }

    /// Writes the dotted form into `out`; label octets are copied verbatim.
    /// Returns the number of octets written.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `out` is shorter than [`dotted_len`](Self::dotted_len).
    pub fn write_dotted(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut pos = 0_usize;
        for (i, label) in self.labels().enumerate() {
            if i > 0 {
                let slot = out.get_mut(pos).ok_or(Error::BufferTooSmall)?;
                *slot = b'.';
                pos += 1;
            }
            let end = pos.checked_add(label.len()).ok_or(Error::BufferTooSmall)?;
            let dst = out.get_mut(pos..end).ok_or(Error::BufferTooSmall)?;
            dst.copy_from_slice(label);
            pos = end;
        }
        Ok(pos)
    }
}

impl fmt::Debug for DomainName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DomainName(<{} octets redacted>)", self.wire.len())
    }
}

/// Iterator over the labels of a [`DomainName`].
#[derive(Clone)]
pub struct Labels<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let (&len, tail) = self.rest.split_first()?;
        if len == 0 {
            self.rest = &[];
            return None;
        }
        let Some((label, after)) = tail.split_at_checked(usize::from(len)) else {
            self.rest = &[];
            return None;
        };
        self.rest = after;
        Some(label)
    }
}

impl fmt::Debug for Labels<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Labels(..)")
    }
}

/// Captive-Portal option (RFC 8910 §2.3). Only a view of the URI octets
/// (trailing NUL padding removed) is exposed; `Debug` shows only its length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CaptivePortal<'a> {
    uri: &'a [u8],
}

impl<'a> CaptivePortal<'a> {
    /// URI octets (not validated as a URI, not UTF-8 checked).
    #[must_use]
    pub const fn uri(&self) -> &'a [u8] {
        self.uri
    }

    /// URI length in octets.
    #[must_use]
    pub const fn uri_len(&self) -> usize {
        self.uri.len()
    }
}

impl fmt::Debug for CaptivePortal<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptivePortal")
            .field("uri_len", &self.uri.len())
            .finish_non_exhaustive()
    }
}

/// PREF64 option (RFC 8781 §4): NAT64 prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Pref64 {
    /// NAT64 prefix (length 96, 64, 56, 48, 40 or 32).
    pub prefix: Ipv6Prefix,
    /// Lifetime in seconds (scaled lifetime × 8, at most 65 528).
    pub lifetime_s: u32,
}

/// A decoded option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NdOption<'a> {
    /// Source Link-Layer Address (1).
    SourceLinkLayer(LinkLayerAddr),
    /// Target Link-Layer Address (2).
    TargetLinkLayer(LinkLayerAddr),
    /// Prefix Information (3).
    PrefixInformation(PrefixInformation),
    /// Redirected Header (4); contents are not interpreted.
    RedirectedHeader {
        /// Octets after the type and length fields.
        len: usize,
    },
    /// MTU (5).
    Mtu(u32),
    /// Route Information (24).
    RouteInformation(RouteInformation),
    /// Recursive DNS Server (25).
    Rdnss(Rdnss<'a>),
    /// DNS Search List (31).
    Dnssl(Dnssl<'a>),
    /// Captive-Portal (37).
    CaptivePortal(CaptivePortal<'a>),
    /// PREF64 (38).
    Pref64(Pref64),
    /// Any other option type (RFC 4861 §4.6: receivers ignore unknown options).
    Unknown {
        /// Option type.
        option_type: u8,
        /// Length field (units of 8 octets).
        length: u8,
    },
}

fn invalid_length(option_type: u8, length: u8) -> Error {
    Error::InvalidOptionLength {
        option_type,
        length,
    }
}

impl<'a> NdOption<'a> {
    /// Decodes one option. `data` is the option without its type and length
    /// octets (`8 × length − 2` octets, as framed by the message reader).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidOptionLength`], [`Error::InvalidPrefixLength`],
    /// [`Error::ReservedRoutePreference`], [`Error::InvalidPref64Code`],
    /// [`Error::InvalidLinkLayerAddress`], [`Error::Truncated`].
    pub fn decode(option_type: u8, length: u8, data: &'a [u8]) -> Result<Self, Error> {
        if length == 0 {
            return Err(Error::ZeroLengthOption(option_type));
        }
        match option_type {
            OPT_SOURCE_LINK_LAYER => Ok(Self::SourceLinkLayer(link_layer(length, data)?)),
            OPT_TARGET_LINK_LAYER => Ok(Self::TargetLinkLayer(link_layer(length, data)?)),
            OPT_PREFIX_INFORMATION => {
                if length != 4 {
                    return Err(invalid_length(option_type, length));
                }
                let prefix_len = byte_at(data, 0)?;
                let flags = byte_at(data, 1)?;
                let prefix = Ipv6Prefix::new(ipv6_at(data, 14)?, prefix_len)
                    .ok_or(Error::InvalidPrefixLength(prefix_len))?;
                Ok(Self::PrefixInformation(PrefixInformation {
                    prefix,
                    on_link: flags & 0x80 != 0,
                    autonomous: flags & 0x40 != 0,
                    router_address: flags & 0x20 != 0,
                    valid_lifetime_s: be32(data, 2)?,
                    preferred_lifetime_s: be32(data, 6)?,
                }))
            }
            OPT_REDIRECTED_HEADER => Ok(Self::RedirectedHeader { len: data.len() }),
            OPT_MTU => {
                if length != 1 {
                    return Err(invalid_length(option_type, length));
                }
                Ok(Self::Mtu(be32(data, 2)?))
            }
            OPT_ROUTE_INFORMATION => route_information(length, data).map(Self::RouteInformation),
            OPT_RDNSS => {
                // Length = 1 + 2 × (number of addresses), at least one address.
                if length < 3 || (length - 1) % 2 != 0 {
                    return Err(invalid_length(option_type, length));
                }
                Ok(Self::Rdnss(Rdnss {
                    lifetime_s: be32(data, 2)?,
                    addrs: data.get(6..).ok_or(Error::Truncated)?,
                }))
            }
            OPT_DNSSL => {
                if length < 2 {
                    return Err(invalid_length(option_type, length));
                }
                Ok(Self::Dnssl(Dnssl {
                    lifetime_s: be32(data, 2)?,
                    names: data.get(6..).ok_or(Error::Truncated)?,
                }))
            }
            OPT_CAPTIVE_PORTAL => {
                let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
                Ok(Self::CaptivePortal(CaptivePortal {
                    uri: data.get(..end).unwrap_or(&[]),
                }))
            }
            OPT_PREF64 => {
                if length != 2 {
                    return Err(invalid_length(option_type, length));
                }
                let word = be16(data, 0)?;
                let code = u8::try_from(word & 0x7).unwrap_or(u8::MAX);
                let prefix_len = match code {
                    0 => 96,
                    1 => 64,
                    2 => 56,
                    3 => 48,
                    4 => 40,
                    5 => 32,
                    other => return Err(Error::InvalidPref64Code(other)),
                };
                let mut octets = [0_u8; 16];
                let top = data.get(2..14).ok_or(Error::Truncated)?;
                if let Some(dst) = octets.get_mut(..12) {
                    dst.copy_from_slice(top);
                }
                let prefix = Ipv6Prefix::new(Ipv6Addr::from(octets), prefix_len)
                    .ok_or(Error::InvalidPrefixLength(prefix_len))?;
                Ok(Self::Pref64(Pref64 {
                    prefix,
                    lifetime_s: u32::from(word >> 3) * 8,
                }))
            }
            _ => Ok(Self::Unknown {
                option_type,
                length,
            }),
        }
    }
}

fn link_layer(length: u8, data: &[u8]) -> Result<LinkLayerAddr, Error> {
    if length == 1 {
        let Some(octets) = data.first_chunk::<6>() else {
            return Err(Error::Truncated);
        };
        let mac = MacAddr(*octets);
        if !mac.is_valid_unicast() {
            return Err(Error::InvalidLinkLayerAddress);
        }
        return Ok(LinkLayerAddr::Ethernet(mac));
    }
    Ok(LinkLayerAddr::Other {
        len: u16::try_from(data.len()).unwrap_or(u16::MAX),
    })
}

fn route_information(length: u8, data: &[u8]) -> Result<RouteInformation, Error> {
    if !(1..=3).contains(&length) {
        return Err(invalid_length(OPT_ROUTE_INFORMATION, length));
    }
    let prefix_len = byte_at(data, 0)?;
    if prefix_len > 128 {
        return Err(Error::InvalidPrefixLength(prefix_len));
    }
    // RFC 4191 §2.3: > 64 needs length 3; > 0 needs length 2 or 3.
    if (prefix_len > 64 && length != 3) || (prefix_len > 0 && length < 2) {
        return Err(invalid_length(OPT_ROUTE_INFORMATION, length));
    }
    let preference = RouterPreference::from_bits(byte_at(data, 1)? >> 3);
    if preference == RouterPreference::Reserved {
        return Err(Error::ReservedRoutePreference);
    }
    let lifetime_s = be32(data, 2)?;
    let mut octets = [0_u8; 16];
    let src = data.get(6..).unwrap_or(&[]);
    let n = src.len().min(16);
    if let (Some(dst), Some(s)) = (octets.get_mut(..n), src.get(..n)) {
        dst.copy_from_slice(s);
    }
    let prefix = Ipv6Prefix::new(Ipv6Addr::from(octets), prefix_len)
        .ok_or(Error::InvalidPrefixLength(prefix_len))?;
    Ok(RouteInformation {
        prefix,
        preference,
        lifetime_s,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn link_layer_option() {
        let data = [0x02, 0, 0, 0, 0, 0x07];
        assert_eq!(
            NdOption::decode(OPT_SOURCE_LINK_LAYER, 1, &data),
            Ok(NdOption::SourceLinkLayer(LinkLayerAddr::Ethernet(MacAddr([
                0x02, 0, 0, 0, 0, 0x07
            ]))))
        );
        let group = [0x33, 0x33, 0, 0, 0, 1];
        assert_eq!(
            NdOption::decode(OPT_TARGET_LINK_LAYER, 1, &group),
            Err(Error::InvalidLinkLayerAddress)
        );
        assert_eq!(
            NdOption::decode(OPT_TARGET_LINK_LAYER, 1, &[0; 6]),
            Err(Error::InvalidLinkLayerAddress)
        );
        assert_eq!(
            NdOption::decode(OPT_SOURCE_LINK_LAYER, 2, &[0; 14]),
            Ok(NdOption::SourceLinkLayer(LinkLayerAddr::Other { len: 14 }))
        );
        assert_eq!(NdOption::decode(OPT_SOURCE_LINK_LAYER, 1, &[2, 0]), Err(Error::Truncated));
    }

    #[test]
    fn zero_length_rejected() {
        assert_eq!(NdOption::decode(OPT_MTU, 0, &[]), Err(Error::ZeroLengthOption(OPT_MTU)));
    }

    #[test]
    fn labels_and_dotted() {
        // "a.bc" = 01 'a' 02 'b' 'c' 00
        let wire = [1, b'a', 2, b'b', b'c', 0];
        let name = DomainName { wire: &wire };
        assert_eq!(name.labels().count(), 2);
        assert_eq!(name.dotted_len(), 4);
        let mut out = [0_u8; 4];
        assert_eq!(name.write_dotted(&mut out), Ok(4));
        assert_eq!(&out, b"a.bc");
        let mut short = [0_u8; 3];
        assert_eq!(name.write_dotted(&mut short), Err(Error::BufferTooSmall));
        assert_eq!(format!("{name:?}"), "DomainName(<6 octets redacted>)");
    }
}
