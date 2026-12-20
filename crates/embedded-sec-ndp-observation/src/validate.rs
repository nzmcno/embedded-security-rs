//! RFC 4861 message validation rules that need IPv6 header metadata.

use core::fmt;
use core::net::Ipv6Addr;

use crate::addr::{is_link_local_unicast, is_multicast, is_solicited_node_multicast, is_unspecified};
use crate::checksum::verify_icmpv6_checksum;
use crate::mac::MacAddr;
use crate::message::{NdpBody, NdpMessage};

/// Required IPv6 Hop Limit for all Neighbor Discovery messages
/// (RFC 4861 §6.1.1, §6.1.2, §7.1.1, §7.1.2, §8.1).
pub const ND_HOP_LIMIT: u8 = 255;

/// Caller-supplied IPv6 (and link-layer) metadata of the packet that carried
/// the ICMPv6 message. The crate does not parse IPv6 or extension headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Meta {
    /// IPv6 source address.
    pub source: Ipv6Addr,
    /// IPv6 destination address.
    pub destination: Ipv6Addr,
    /// IPv6 Hop Limit as received.
    pub hop_limit: u8,
    /// Link-layer (e.g. Ethernet) source address, if known.
    pub link_source: Option<MacAddr>,
    /// The packet was an IPv6 fragment or reassembled from fragments
    /// (RFC 6980 §5: such ND messages must be ignored).
    pub fragmented: bool,
}

impl Ipv6Meta {
    /// Metadata without link-layer source, not fragmented.
    #[must_use]
    pub const fn new(source: Ipv6Addr, destination: Ipv6Addr, hop_limit: u8) -> Self {
        Self {
            source,
            destination,
            hop_limit,
            link_source: None,
            fragmented: false,
        }
    }

    /// Sets the link-layer source address.
    #[must_use]
    pub fn with_link_source(mut self, mac: MacAddr) -> Self {
        self.link_source = Some(mac);
        self
    }
}

/// A violated validation rule. Per RFC 4861 such messages are silently
/// discarded by hosts; this crate reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Violation {
    /// The ND message arrived fragmented (RFC 6980 §5).
    Fragmented,
    /// IPv6 Hop Limit is not 255: the message was forwarded by a router, so
    /// it did not originate on this link (off-link spoofing indicator).
    HopLimit(u8),
    /// ICMPv6 code is not 0.
    NonZeroCode(u8),
    /// ICMPv6 checksum does not verify.
    ChecksumMismatch,
    /// IPv6 source is a multicast address (RFC 4291 §2.7).
    MulticastSource,
    /// RA or Redirect from a source that is not link-local (§6.1.2, §8.1).
    SourceNotLinkLocal,
    /// RS or NS from `::` carries a Source Link-Layer Address option
    /// (§6.1.1, §7.1.1).
    UnspecifiedSourceWithLinkLayerOption,
    /// NS from `::` not sent to a solicited-node multicast address (§7.1.1).
    UnspecifiedSourceNotSolicitedNode,
    /// NS/NA Target Address is multicast (§7.1.1, §7.1.2).
    MulticastTarget,
    /// NA with the Solicited flag sent to a multicast destination (§7.1.2).
    SolicitedFlagToMulticast,
    /// Redirect Destination Address is multicast (§8.1).
    MulticastRedirectDestination,
    /// Redirect Target is neither link-local nor equal to the Destination (§8.1).
    InvalidRedirectTarget,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fragmented => f.write_str("neighbor discovery message was fragmented"),
            Self::HopLimit(h) => write!(f, "hop limit {h} is not 255 (off-link origin)"),
            Self::NonZeroCode(c) => write!(f, "icmpv6 code {c} is not 0"),
            Self::ChecksumMismatch => f.write_str("icmpv6 checksum mismatch"),
            Self::MulticastSource => f.write_str("multicast source address"),
            Self::SourceNotLinkLocal => f.write_str("source address is not link-local"),
            Self::UnspecifiedSourceWithLinkLayerOption => {
                f.write_str("unspecified source with a source link-layer address option")
            }
            Self::UnspecifiedSourceNotSolicitedNode => {
                f.write_str("unspecified source not sent to a solicited-node address")
            }
            Self::MulticastTarget => f.write_str("multicast target address"),
            Self::SolicitedFlagToMulticast => {
                f.write_str("solicited advertisement sent to a multicast destination")
            }
            Self::MulticastRedirectDestination => f.write_str("multicast redirect destination"),
            Self::InvalidRedirectTarget => {
                f.write_str("redirect target is neither link-local nor the destination")
            }
        }
    }
}

impl core::error::Error for Violation {}

/// Applies the RFC 4861 (§6.1.1, §6.1.2, §7.1.1, §7.1.2, §8.1) and RFC 6980
/// validity checks that need IPv6 metadata. Returns the first violated rule
/// in this order: fragmented, hop limit, code, checksum (if
/// `verify_checksum`), multicast source, then type-specific rules.
///
/// Option framing and minimum lengths were already checked by
/// [`parse_ndp`](crate::parse_ndp). The Redirect rule "source is the current
/// first-hop router for the destination" needs a routing table and is left
/// to [`NdpMonitor`](crate::NdpMonitor) (known-router check).
///
/// # Errors
///
/// The first [`Violation`] found.
pub fn validate(
    message: &NdpMessage<'_>,
    meta: &Ipv6Meta,
    verify_checksum: bool,
) -> Result<(), Violation> {
    if meta.fragmented {
        return Err(Violation::Fragmented);
    }
    if meta.hop_limit != ND_HOP_LIMIT {
        return Err(Violation::HopLimit(meta.hop_limit));
    }
    if message.code != 0 {
        return Err(Violation::NonZeroCode(message.code));
    }
    if verify_checksum && !verify_icmpv6_checksum(meta.source, meta.destination, message.raw()) {
        return Err(Violation::ChecksumMismatch);
    }
    if is_multicast(&meta.source) {
        return Err(Violation::MulticastSource);
    }
    let unspecified_source = is_unspecified(&meta.source);
    match message.body {
        NdpBody::RouterSolicitation => {
            if unspecified_source && message.has_source_link_layer_option() {
                return Err(Violation::UnspecifiedSourceWithLinkLayerOption);
            }
        }
        NdpBody::RouterAdvertisement(_) => {
            if !is_link_local_unicast(&meta.source) {
                return Err(Violation::SourceNotLinkLocal);
            }
        }
        NdpBody::NeighborSolicitation { target } => {
            if is_multicast(&target) {
                return Err(Violation::MulticastTarget);
            }
            if unspecified_source {
                if !is_solicited_node_multicast(&meta.destination) {
                    return Err(Violation::UnspecifiedSourceNotSolicitedNode);
                }
                if message.has_source_link_layer_option() {
                    return Err(Violation::UnspecifiedSourceWithLinkLayerOption);
                }
            }
        }
        NdpBody::NeighborAdvertisement(na) => {
            if is_multicast(&na.target) {
                return Err(Violation::MulticastTarget);
            }
            if na.solicited && is_multicast(&meta.destination) {
                return Err(Violation::SolicitedFlagToMulticast);
            }
        }
        NdpBody::Redirect {
            target,
            destination,
        } => {
            if !is_link_local_unicast(&meta.source) {
                return Err(Violation::SourceNotLinkLocal);
            }
            if is_multicast(&destination) {
                return Err(Violation::MulticastRedirectDestination);
            }
            if !is_link_local_unicast(&target) && target != destination {
                return Err(Violation::InvalidRedirectTarget);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_is_informative() {
        assert!(Violation::HopLimit(64).to_string().contains("64"));
        assert!(Violation::NonZeroCode(1).to_string().contains('1'));
        assert!(!Violation::Fragmented.to_string().is_empty());
        assert!(!Violation::InvalidRedirectTarget.to_string().is_empty());
    }

    #[test]
    fn meta_builders() {
        let m = Ipv6Meta::new(Ipv6Addr::UNSPECIFIED, Ipv6Addr::LOCALHOST, 255)
            .with_link_source(MacAddr([2, 0, 0, 0, 0, 1]));
        assert_eq!(m.link_source, Some(MacAddr([2, 0, 0, 0, 0, 1])));
        assert!(!m.fragmented);
    }
}
