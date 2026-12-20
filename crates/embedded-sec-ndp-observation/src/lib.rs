//! `embedded-sec-ndp-observation`: passive, bounded validation and
//! observation of supplied IPv6 Neighbor Discovery messages (RFC 4861).
//!
//! * [`parse_ndp`]: dependency-free, panic-free reader for Router
//!   Solicitation (133), Router Advertisement (134), Neighbor Solicitation
//!   (135), Neighbor Advertisement (136) and Redirect (137), with validated
//!   option framing and lazy typed option decoding ([`NdOption`]: SLLA, TLLA,
//!   Prefix Information, Redirected Header, MTU, Route Information, RDNSS,
//!   DNSSL, Captive Portal, PREF64, unknown).
//! * [`validate()`]: RFC 4861 §6.1.1/§6.1.2/§7.1.1/§7.1.2/§8.1 and RFC 6980
//!   rules that need caller-supplied IPv6 metadata ([`Ipv6Meta`]): hop limit
//!   255, code 0, checksum ([`verify_icmpv6_checksum`]), link-local router
//!   sources, unspecified-source rules, multicast targets.
//! * [`NdpMonitor<N, R, P, D>`]: fixed-capacity neighbour, router, prefix
//!   and DAD tables producing typed [`Finding`]s with [`Severity`]: rogue
//!   RAs against an [`AuthorizedRouter`] allowlist, router deprecation,
//!   configuration changes (flags, preference, MTU, RDNSS, DNSSL, captive
//!   portal, PREF64), prefix additions / deprecations / withdrawals,
//!   unexpected prefixes and DNS servers, MTU below 1280, NA override-driven
//!   mapping changes and flip-flops, DAD conflicts, Redirects.
//!
//! The crate only analyses data handed to it. It never builds or sends
//! Neighbor Discovery traffic. Findings are indicators, not attributions.
//!
//! ```rust,ignore
//! use embedded_sec_ndp_observation::{
//!     AuthorizedRouter, Findings, Ipv6Meta, NdpMonitor, NdpMonitorConfig, NdpPolicy,
//! };
//!
//! static ROUTERS: [AuthorizedRouter; 1] = [AuthorizedRouter::new(ROUTER_LINK_LOCAL)];
//! let policy = NdpPolicy { authorized_routers: Some(&ROUTERS), ..NdpPolicy::DEFAULT };
//! let mut monitor: NdpMonitor<64, 4, 16, 8> = NdpMonitor::new(NdpMonitorConfig::DEFAULT);
//! let mut findings: Findings<8> = Findings::new();
//! let meta = Ipv6Meta::new(ipv6_src, ipv6_dst, hop_limit).with_link_source(eth_src);
//! monitor.observe(&policy, icmpv6_message, &meta, now_ms, &mut findings);
//! for f in findings.iter() { /* f.kind(), f.severity(), evidence */ }
//! findings.clear();
//! ```
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod addr;
mod checksum;
mod error;
mod finding;
mod mac;
mod message;
mod monitor;
mod option;
mod state;
mod validate;

pub use addr::{
    is_link_local_unicast, is_multicast, is_solicited_node_multicast, is_unspecified,
    solicited_node_of, Ipv6Prefix,
};
pub use checksum::{icmpv6_checksum, verify_icmpv6_checksum, NEXT_HEADER_ICMPV6};
pub use error::Error;
pub use finding::{
    ConfigChange, DadConflictKind, Finding, FindingKind, Findings, LearnSource, PrefixIssue,
    RogueReason, Severity,
};
pub use mac::MacAddr;
pub use message::{
    parse_ndp, MessageType, NdpBody, NdpMessage, NeighborAdvertisement, Options, RawOption,
    RouterAdvertisement, RouterPreference, TYPE_NEIGHBOR_ADVERTISEMENT,
    TYPE_NEIGHBOR_SOLICITATION, TYPE_REDIRECT, TYPE_ROUTER_ADVERTISEMENT,
    TYPE_ROUTER_SOLICITATION,
};
pub use monitor::{
    AuthorizedRouter, NdpMonitor, NdpMonitorConfig, NdpPolicy, NdpStats, Outcome, IPV6_MIN_MTU,
};
pub use option::{
    AddrIter, CaptivePortal, Dnssl, DomainName, DomainNames, Labels, LinkLayerAddr, NdOption,
    Pref64, PrefixInformation, Rdnss, RouteInformation, INFINITE_LIFETIME, MAX_DOMAIN_NAME_LEN,
    MAX_LABEL_LEN, OPT_CAPTIVE_PORTAL, OPT_DNSSL, OPT_MTU, OPT_PREF64, OPT_PREFIX_INFORMATION,
    OPT_RDNSS, OPT_REDIRECTED_HEADER, OPT_ROUTE_INFORMATION, OPT_SOURCE_LINK_LAYER,
    OPT_TARGET_LINK_LAYER,
};
pub use state::{NeighborBinding, PrefixEntry, RouterState, MAX_RDNSS_PER_ROUTER};
pub use validate::{validate, Ipv6Meta, Violation, ND_HOP_LIMIT};
