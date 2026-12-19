//! Caller-supplied allowlist baseline.

use crate::types::{HostId, Protocol, Service};

/// A host the baseline expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExpectedHost {
    /// Identity used for matching observations.
    pub id: HostId,
    /// If `true`, the host must be observed at least once per
    /// [`Baseline::host_missing_timeout_ms`], otherwise
    /// [`Deviation::HostMissing`](crate::Deviation::HostMissing) is reported.
    pub required: bool,
}

impl ExpectedHost {
    /// A host that is allowed but not required to be present.
    #[must_use]
    pub const fn allowed(id: HostId) -> Self {
        Self {
            id,
            required: false,
        }
    }

    /// A host that must be seen regularly.
    #[must_use]
    pub const fn required(id: HostId) -> Self {
        Self { id, required: true }
    }
}

/// Limit on how many previously unseen unknown hosts may appear per window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NewHostRate {
    /// Maximum number of new unknown hosts per window; exceeding it yields
    /// [`Deviation::RateExceeded`](crate::Deviation::RateExceeded).
    pub max_new_hosts: u32,
    /// Fixed window length in milliseconds (must be non-zero).
    pub window_ms: u64,
}

/// Allowlist baseline. All slices are borrowed (typically `'static`).
///
/// An empty slice means "nothing of this kind is expected": every
/// observation of that kind deviates. Callers who do not want a check simply
/// do not feed that kind of observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Baseline<'a> {
    /// Expected hosts.
    pub hosts: &'a [ExpectedHost],
    /// Expected services (exact `(ip, protocol, port)` matches).
    pub services: &'a [Service],
    /// Expected protocols.
    pub protocols: &'a [Protocol],
    /// Optional new-host rate limit.
    pub new_host_rate: Option<NewHostRate>,
    /// Silence after which a required host is reported missing; `0` disables
    /// the check.
    pub host_missing_timeout_ms: u64,
    /// A deviation with the same key is reported at most once per window;
    /// `0` disables suppression.
    pub suppression_window_ms: u64,
}

impl<'a> Baseline<'a> {
    /// Default suppression window: 5 minutes.
    pub const DEFAULT_SUPPRESSION_WINDOW_MS: u64 = 300_000;

    /// Builds a baseline with no rate limit, no missing-host check and the
    /// default suppression window.
    #[must_use]
    pub const fn new(
        hosts: &'a [ExpectedHost],
        services: &'a [Service],
        protocols: &'a [Protocol],
    ) -> Self {
        Self {
            hosts,
            services,
            protocols,
            new_host_rate: None,
            host_missing_timeout_ms: 0,
            suppression_window_ms: Self::DEFAULT_SUPPRESSION_WINDOW_MS,
        }
    }

    /// Sets the new-host rate limit.
    #[must_use]
    pub const fn with_new_host_rate(mut self, rate: NewHostRate) -> Self {
        self.new_host_rate = Some(rate);
        self
    }

    /// Sets the missing-host timeout (`0` disables).
    #[must_use]
    pub const fn with_host_missing_timeout(mut self, timeout_ms: u64) -> Self {
        self.host_missing_timeout_ms = timeout_ms;
        self
    }

    /// Sets the suppression window (`0` disables suppression).
    #[must_use]
    pub const fn with_suppression_window(mut self, window_ms: u64) -> Self {
        self.suppression_window_ms = window_ms;
        self
    }

    /// Returns `true` if any expected host matches `host`
    /// (see [`HostId::matches`]).
    #[must_use]
    pub fn is_known_host(&self, host: &HostId) -> bool {
        self.hosts.iter().any(|expected| expected.id.matches(host))
    }

    /// Returns `true` if `service` is listed exactly.
    #[must_use]
    pub fn is_known_service(&self, service: &Service) -> bool {
        self.services.contains(service)
    }

    /// Returns `true` if `protocol` is listed.
    #[must_use]
    pub fn is_expected_protocol(&self, protocol: Protocol) -> bool {
        self.protocols.contains(&protocol)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::MacAddr;
    use core::net::{IpAddr, Ipv4Addr};

    const GW: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    static HOSTS: [ExpectedHost; 1] = [ExpectedHost::required(HostId::MacIp(
        MacAddr([0x02, 0, 0, 0, 0, 0x01]),
        GW,
    ))];
    static SERVICES: [Service; 1] = [Service::new(GW, 17, 53)];
    static PROTOCOLS: [Protocol; 2] = [Protocol::EtherType(0x0800), Protocol::Ip(17)];

    #[test]
    fn membership_checks() {
        let b = Baseline::new(&HOSTS, &SERVICES, &PROTOCOLS);
        assert!(b.is_known_host(&HostId::Ip(GW)));
        assert!(!b.is_known_host(&HostId::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)))));
        assert!(b.is_known_service(&Service::new(GW, 17, 53)));
        assert!(!b.is_known_service(&Service::new(GW, 6, 53)));
        assert!(b.is_expected_protocol(Protocol::Ip(17)));
        assert!(!b.is_expected_protocol(Protocol::Ip(6)));
        assert!(!b.is_expected_protocol(Protocol::EtherType(0x86DD)));
    }

    #[test]
    fn builder_sets_fields() {
        let b = Baseline::new(&[], &[], &[])
            .with_host_missing_timeout(10)
            .with_suppression_window(0)
            .with_new_host_rate(NewHostRate {
                max_new_hosts: 3,
                window_ms: 1_000,
            });
        assert_eq!(b.host_missing_timeout_ms, 10);
        assert_eq!(b.suppression_window_ms, 0);
        assert_eq!(b.new_host_rate.map(|r| r.max_new_hosts), Some(3));
        assert!(!b.is_known_host(&HostId::Ip(GW)), "empty baseline knows nothing");
    }
}
