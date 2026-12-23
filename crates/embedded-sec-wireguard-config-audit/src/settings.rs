//! Typed settings, for firmware that keeps them in code.

use core::fmt;

use crate::field::Field;
use crate::finding::{FindingKind, Findings, Severity};
use crate::key::{KeyStatus, PublicKey};
use crate::model::{Model, Port};
use crate::prefix::Prefix;
use crate::value;

/// Settings of the interface. Holds the status of the private key, not the key.
#[derive(Debug, Clone, Copy)]
pub struct InterfaceSettings {
    private_key: KeyStatus,
    listen_port: u16,
    mtu: Option<u16>,
}

impl InterfaceSettings {
    /// Settings with a random port. See [`KeyStatus::from_base64`] and
    /// [`KeyStatus::from_bytes`] for the private key.
    #[must_use]
    pub const fn new(private_key: KeyStatus) -> Self {
        Self {
            private_key,
            listen_port: 0,
            mtu: None,
        }
    }

    /// Sets the UDP port, 0 for a random one.
    #[must_use]
    pub const fn with_listen_port(mut self, port: u16) -> Self {
        self.listen_port = port;
        self
    }

    /// Sets the MTU of the tunnel.
    #[must_use]
    pub const fn with_mtu(mut self, mtu: u16) -> Self {
        self.mtu = Some(mtu);
        self
    }
}

/// Settings of a peer. Holds the status of the preshared key, not the key.
#[derive(Clone, Copy)]
pub struct PeerSettings<'a> {
    public_key: PublicKey,
    preshared_key: KeyStatus,
    allowed_ips: &'a [Prefix],
    endpoint: Option<(&'a str, u16)>,
    keepalive: u16,
}

impl<'a> PeerSettings<'a> {
    /// Settings without preshared key, endpoint and keepalive.
    #[must_use]
    pub const fn new(public_key: PublicKey, allowed_ips: &'a [Prefix]) -> Self {
        Self {
            public_key,
            preshared_key: KeyStatus::Missing,
            allowed_ips,
            endpoint: None,
            keepalive: 0,
        }
    }

    /// Sets the status of the preshared key.
    #[must_use]
    pub const fn with_preshared_key(mut self, status: KeyStatus) -> Self {
        self.preshared_key = status;
        self
    }

    /// Sets the endpoint. `host` is a name or an address, IPv6 without brackets.
    #[must_use]
    pub const fn with_endpoint(mut self, host: &'a str, port: u16) -> Self {
        self.endpoint = Some((host, port));
        self
    }

    /// Sets the keepalive interval in seconds, 0 for off.
    #[must_use]
    pub const fn with_keepalive(mut self, seconds: u16) -> Self {
        self.keepalive = seconds;
        self
    }
}

impl fmt::Debug for PeerSettings<'_> {
    /// Leaves out addresses and the endpoint, which identify a network.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerSettings")
            .field("public_key", &self.public_key)
            .field("preshared_key", &self.preshared_key)
            .field("allowed_ips", &self.allowed_ips.len())
            .field("has_endpoint", &self.endpoint.is_some())
            .field("keepalive", &self.keepalive)
            .finish()
    }
}

/// Reports what is wrong with a preshared key. It is optional, so a missing one is
/// not reported.
pub(crate) fn check_preshared_key<const F: usize>(
    status: KeyStatus,
    location: crate::Location,
    findings: &mut Findings<F>,
) {
    let kind = match status {
        KeyStatus::AllZero => FindingKind::PresharedKeyZero,
        KeyStatus::Malformed => FindingKind::ValueMalformed(Field::PresharedKey),
        KeyStatus::PublishedExample => FindingKind::PresharedKeyExample,
        KeyStatus::Missing | KeyStatus::Set => return,
    };
    findings.report(Severity::Medium, kind, location);
}

pub(crate) fn load<const P: usize, const A: usize, const F: usize>(
    interface: &InterfaceSettings,
    peers: &[PeerSettings<'_>],
    model: &mut Model<P, A>,
    findings: &mut Findings<F>,
) {
    let place = model.interface.location;
    model.set_private_key(interface.private_key, place, findings);
    if interface.listen_port != 0 {
        model.interface.port = Port::Fixed;
    }
    if let Some(mtu) = interface.mtu {
        model.set_mtu(u32::from(mtu), place, findings);
    }
    for peer in peers {
        // Line 0 stands for "no line".
        let place = model.open_peer(0, findings);
        model.set_public_key(peer.public_key, place, findings);
        check_preshared_key(peer.preshared_key, place, findings);
        for (index, prefix) in peer.allowed_ips.iter().enumerate() {
            model.add_prefix(*prefix, place.entry_at(index), findings);
        }
        if let Some((host, port)) = peer.endpoint {
            model.set_endpoint(value::endpoint_from_parts(host, port), place, findings);
        }
        model.set_keepalive(peer.keepalive);
    }
}
