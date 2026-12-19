//! Service keys, observations and stored records.

use core::fmt;
use core::net::IpAddr;

use crate::text::{AuthorizationRef, BannerText, ProductText, ProtocolLabel, VersionText};
use crate::Error;

/// Transport protocol of a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transport {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl Transport {
    /// Lowercase name used in exports (`tcp` / `udp`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Port state as *reported by the caller's own authorized tooling*.
///
/// This crate never probes; it stores what it is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PortState {
    /// The service accepted connections / answered.
    Open,
    /// The host answered that nothing listens on the port.
    Closed,
    /// No answer or an answer indicating filtering.
    Filtered,
    /// The reporting tool could not determine the state.
    Unknown,
}

impl PortState {
    /// Lowercase name used in exports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Filtered => "filtered",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for PortState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Identifier of the tool or sensor that produced an observation
/// (caller-defined numbering).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SourceId(pub u16);

/// Unique key of a service: address, transport and port.
///
/// Ordering (used for deterministic storage): IPv4 before IPv6, then address
/// octets, then TCP before UDP, then port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceKey {
    addr: IpAddr,
    transport: Transport,
    port: u16,
}

impl ServiceKey {
    /// Builds a key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPort`] for port 0.
    pub const fn new(addr: IpAddr, transport: Transport, port: u16) -> Result<Self, Error> {
        if port == 0 {
            return Err(Error::InvalidPort);
        }
        Ok(Self {
            addr,
            transport,
            port,
        })
    }

    /// Host address.
    #[must_use]
    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    /// Transport protocol.
    #[must_use]
    pub const fn transport(&self) -> Transport {
        self.transport
    }

    /// Port number (never 0).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

/// Set of record fields that differ between two states of a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ChangeSet(u8);

impl ChangeSet {
    /// Port state changed.
    pub const STATE: Self = Self(1);
    /// Protocol label changed.
    pub const PROTOCOL: Self = Self(1 << 1);
    /// Banner changed.
    pub const BANNER: Self = Self(1 << 2);
    /// Product changed.
    pub const PRODUCT: Self = Self(1 << 3);
    /// Version changed.
    pub const VERSION: Self = Self(1 << 4);
    /// TLS flag changed.
    pub const TLS: Self = Self(1 << 5);
    /// Authorization reference changed.
    pub const AUTHORIZATION: Self = Self(1 << 6);

    /// The empty set.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// `true` when no field changed.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// `true` when every bit of `other` is set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Union of two sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Adds `other` to `self`.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Raw bit representation (stable within this crate version only).
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }
}

/// One report about a service, produced by the caller's authorized tooling.
///
/// Optional fields set to `None` mean "not observed this time" and never
/// erase previously recorded values when merged.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Observation {
    /// Service key.
    pub key: ServiceKey,
    /// Reported port state.
    pub state: PortState,
    /// Protocol label, if identified.
    pub protocol: Option<ProtocolLabel>,
    /// Banner bytes, if captured.
    pub banner: Option<BannerText>,
    /// Product string, if identified.
    pub product: Option<ProductText>,
    /// Version string, if identified.
    pub version: Option<VersionText>,
    /// Whether TLS was negotiated, if known.
    pub tls: Option<bool>,
    /// Caller-supplied observation time (monotonic, caller-defined units).
    pub observed_at: u64,
    /// Producing tool or sensor.
    pub source: SourceId,
    /// Mandatory authorization reference.
    pub authorization: AuthorizationRef,
}

impl Observation {
    /// Creates an observation with all optional fields unset.
    #[must_use]
    pub const fn new(
        key: ServiceKey,
        state: PortState,
        authorization: AuthorizationRef,
        observed_at: u64,
        source: SourceId,
    ) -> Self {
        Self {
            key,
            state,
            protocol: None,
            banner: None,
            product: None,
            version: None,
            tls: None,
            observed_at,
            source,
            authorization,
        }
    }

    /// Sets the protocol label.
    #[must_use]
    pub fn with_protocol(mut self, protocol: ProtocolLabel) -> Self {
        self.protocol = Some(protocol);
        self
    }

    /// Sets the banner (truncated to [`MAX_BANNER_LEN`](crate::MAX_BANNER_LEN)).
    #[must_use]
    pub fn with_banner(mut self, banner: &[u8]) -> Self {
        self.banner = Some(BannerText::new_truncating(banner));
        self
    }

    /// Sets the product (truncated to [`MAX_PRODUCT_LEN`](crate::MAX_PRODUCT_LEN)).
    #[must_use]
    pub fn with_product(mut self, product: &[u8]) -> Self {
        self.product = Some(ProductText::new_truncating(product));
        self
    }

    /// Sets the version (truncated to [`MAX_VERSION_LEN`](crate::MAX_VERSION_LEN)).
    #[must_use]
    pub fn with_version(mut self, version: &[u8]) -> Self {
        self.version = Some(VersionText::new_truncating(version));
        self
    }

    /// Sets the TLS flag.
    #[must_use]
    pub fn with_tls(mut self, tls: bool) -> Self {
        self.tls = Some(tls);
        self
    }
}

/// A stored service record. Read-only outside the crate so that invariants
/// (`first_seen <= last_seen`, non-empty authorization) always hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRecord {
    pub(crate) key: ServiceKey,
    pub(crate) state: PortState,
    pub(crate) protocol: Option<ProtocolLabel>,
    pub(crate) banner: Option<BannerText>,
    pub(crate) product: Option<ProductText>,
    pub(crate) version: Option<VersionText>,
    pub(crate) tls: Option<bool>,
    pub(crate) first_seen: u64,
    pub(crate) last_seen: u64,
    pub(crate) source: SourceId,
    pub(crate) authorization: AuthorizationRef,
    pub(crate) change_count: u32,
}

impl ServiceRecord {
    pub(crate) fn from_observation(obs: &Observation) -> Self {
        Self {
            key: obs.key,
            state: obs.state,
            protocol: obs.protocol,
            banner: obs.banner,
            product: obs.product,
            version: obs.version,
            tls: obs.tls,
            first_seen: obs.observed_at,
            last_seen: obs.observed_at,
            source: obs.source,
            authorization: obs.authorization,
            change_count: 0,
        }
    }

    /// Fields of `self` that a newer observation would change. Optional
    /// fields that the observation does not carry are ignored.
    pub(crate) fn changes_from(&self, obs: &Observation) -> ChangeSet {
        let mut c = ChangeSet::empty();
        if self.state != obs.state {
            c.insert(ChangeSet::STATE);
        }
        if obs.protocol.is_some() && obs.protocol != self.protocol {
            c.insert(ChangeSet::PROTOCOL);
        }
        if obs.banner.is_some() && obs.banner != self.banner {
            c.insert(ChangeSet::BANNER);
        }
        if obs.product.is_some() && obs.product != self.product {
            c.insert(ChangeSet::PRODUCT);
        }
        if obs.version.is_some() && obs.version != self.version {
            c.insert(ChangeSet::VERSION);
        }
        if obs.tls.is_some() && obs.tls != self.tls {
            c.insert(ChangeSet::TLS);
        }
        if obs.authorization != self.authorization {
            c.insert(ChangeSet::AUTHORIZATION);
        }
        c
    }

    /// Applies a newer-or-equal observation, returning the changed fields.
    pub(crate) fn apply(&mut self, obs: &Observation) -> ChangeSet {
        let changes = self.changes_from(obs);
        self.state = obs.state;
        if obs.protocol.is_some() {
            self.protocol = obs.protocol;
        }
        if obs.banner.is_some() {
            self.banner = obs.banner;
        }
        if obs.product.is_some() {
            self.product = obs.product;
        }
        if obs.version.is_some() {
            self.version = obs.version;
        }
        if obs.tls.is_some() {
            self.tls = obs.tls;
        }
        self.authorization = obs.authorization;
        self.source = obs.source;
        self.last_seen = obs.observed_at;
        if !changes.is_empty() {
            self.change_count = self.change_count.saturating_add(1);
        }
        changes
    }

    /// Field-by-field comparison of two records (used by diff). `None` versus
    /// `Some` counts as a change. Times, source and counters are ignored.
    #[must_use]
    pub fn compare(&self, other: &Self) -> ChangeSet {
        let mut c = ChangeSet::empty();
        if self.state != other.state {
            c.insert(ChangeSet::STATE);
        }
        if self.protocol != other.protocol {
            c.insert(ChangeSet::PROTOCOL);
        }
        if self.banner != other.banner {
            c.insert(ChangeSet::BANNER);
        }
        if self.product != other.product {
            c.insert(ChangeSet::PRODUCT);
        }
        if self.version != other.version {
            c.insert(ChangeSet::VERSION);
        }
        if self.tls != other.tls {
            c.insert(ChangeSet::TLS);
        }
        if self.authorization != other.authorization {
            c.insert(ChangeSet::AUTHORIZATION);
        }
        c
    }

    /// Service key.
    #[must_use]
    pub const fn key(&self) -> &ServiceKey {
        &self.key
    }
    /// Last reported port state.
    #[must_use]
    pub const fn state(&self) -> PortState {
        self.state
    }
    /// Protocol label, if any observation carried one.
    #[must_use]
    pub const fn protocol(&self) -> Option<&ProtocolLabel> {
        self.protocol.as_ref()
    }
    /// Latest banner, if any.
    #[must_use]
    pub const fn banner(&self) -> Option<&BannerText> {
        self.banner.as_ref()
    }
    /// Latest product string, if any.
    #[must_use]
    pub const fn product(&self) -> Option<&ProductText> {
        self.product.as_ref()
    }
    /// Latest version string, if any.
    #[must_use]
    pub const fn version(&self) -> Option<&VersionText> {
        self.version.as_ref()
    }
    /// TLS flag, if known.
    #[must_use]
    pub const fn tls(&self) -> Option<bool> {
        self.tls
    }
    /// Earliest observation time.
    #[must_use]
    pub const fn first_seen(&self) -> u64 {
        self.first_seen
    }
    /// Latest applied observation time.
    #[must_use]
    pub const fn last_seen(&self) -> u64 {
        self.last_seen
    }
    /// Source of the latest applied observation.
    #[must_use]
    pub const fn source(&self) -> SourceId {
        self.source
    }
    /// Authorization reference of the latest applied observation.
    #[must_use]
    pub const fn authorization(&self) -> &AuthorizationRef {
        &self.authorization
    }
    /// Number of applied observations that changed at least one field
    /// (saturating).
    #[must_use]
    pub const fn change_count(&self) -> u32 {
        self.change_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::Ipv4Addr;

    fn auth(s: &str) -> AuthorizationRef {
        AuthorizationRef::new(s).unwrap()
    }

    fn key(port: u16) -> ServiceKey {
        ServiceKey::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), Transport::Tcp, port).unwrap()
    }

    #[test]
    fn port_zero_rejected() {
        let r = ServiceKey::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), Transport::Udp, 0);
        assert_eq!(r, Err(Error::InvalidPort));
        assert!(ServiceKey::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), Transport::Udp, 1).is_ok());
        assert!(ServiceKey::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), Transport::Udp, u16::MAX).is_ok());
    }

    #[test]
    fn key_ordering_v4_before_v6_then_transport_then_port() {
        use core::net::Ipv6Addr;
        let v4 = ServiceKey::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200)), Transport::Udp, 9).unwrap();
        let v6 = ServiceKey::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)), Transport::Tcp, 1).unwrap();
        assert!(v4 < v6);
        let tcp = ServiceKey::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), Transport::Tcp, 65535).unwrap();
        let udp = ServiceKey::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), Transport::Udp, 1).unwrap();
        assert!(tcp < udp);
        assert!(key(22) < key(443));
    }

    #[test]
    fn change_set_operations() {
        let mut c = ChangeSet::empty();
        assert!(c.is_empty());
        c.insert(ChangeSet::STATE);
        c.insert(ChangeSet::TLS);
        assert!(c.contains(ChangeSet::STATE));
        assert!(c.contains(ChangeSet::STATE.union(ChangeSet::TLS)));
        assert!(!c.contains(ChangeSet::BANNER));
        assert_eq!(c.bits(), 1 | (1 << 5));
    }

    #[test]
    fn apply_ignores_absent_optional_fields() {
        let first = Observation::new(key(22), PortState::Open, auth("ENG-1"), 10, SourceId(1))
            .with_banner(b"SSH-2.0-Synthetic_1.0")
            .with_tls(false);
        let mut rec = ServiceRecord::from_observation(&first);
        let second = Observation::new(key(22), PortState::Open, auth("ENG-1"), 20, SourceId(2));
        let changes = rec.apply(&second);
        assert!(changes.is_empty());
        assert_eq!(rec.banner().map(|b| b.as_bytes()), Some(&b"SSH-2.0-Synthetic_1.0"[..]));
        assert_eq!(rec.tls(), Some(false));
        assert_eq!(rec.last_seen(), 20);
        assert_eq!(rec.first_seen(), 10);
        assert_eq!(rec.source(), SourceId(2));
        assert_eq!(rec.change_count(), 0);
    }

    #[test]
    fn apply_reports_each_changed_field() {
        let first = Observation::new(key(443), PortState::Filtered, auth("ENG-1"), 1, SourceId(1));
        let mut rec = ServiceRecord::from_observation(&first);
        let second = Observation::new(key(443), PortState::Open, auth("ENG-2"), 2, SourceId(1))
            .with_protocol(ProtocolLabel::new("https").unwrap())
            .with_banner(b"HTTP/1.1 200 OK")
            .with_product(b"synthetic-httpd")
            .with_version(b"1.0")
            .with_tls(true);
        let c = rec.apply(&second);
        for bit in [
            ChangeSet::STATE,
            ChangeSet::PROTOCOL,
            ChangeSet::BANNER,
            ChangeSet::PRODUCT,
            ChangeSet::VERSION,
            ChangeSet::TLS,
            ChangeSet::AUTHORIZATION,
        ] {
            assert!(c.contains(bit));
        }
        assert_eq!(rec.change_count(), 1);
        assert_eq!(rec.authorization().as_str(), "ENG-2");
    }

    #[test]
    fn change_count_saturates() {
        let first = Observation::new(key(80), PortState::Open, auth("ENG-1"), 1, SourceId(1));
        let mut rec = ServiceRecord::from_observation(&first);
        rec.change_count = u32::MAX;
        let second = Observation::new(key(80), PortState::Closed, auth("ENG-1"), 2, SourceId(1));
        rec.apply(&second);
        assert_eq!(rec.change_count(), u32::MAX);
    }

    #[test]
    fn compare_treats_none_vs_some_as_change() {
        let a = ServiceRecord::from_observation(&Observation::new(key(80), PortState::Open, auth("E"), 1, SourceId(0)));
        let b = ServiceRecord::from_observation(
            &Observation::new(key(80), PortState::Open, auth("E"), 5, SourceId(9)).with_tls(false),
        );
        assert_eq!(a.compare(&b), ChangeSet::TLS);
        assert!(a.compare(&a).is_empty());
    }
}
