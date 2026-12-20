//! Caller-owned policy: allowlisted networks and PMF-required BSSIDs.
//!
//! The policy is borrowed for each [`crate::Detector::observe`] call, so it can
//! live in `static` data, on the stack, or be swapped at run time. Nothing is
//! copied into the detector.

use core::fmt;

use crate::body::{SecurityClass, SSID_MAX_LEN};
use crate::mac::MacAddr;

/// A set of channel numbers 0–255. The empty set means "any channel".
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ChannelSet {
    bits: [u64; 4],
}

impl ChannelSet {
    /// The empty set, interpreted as "any channel is expected".
    #[must_use]
    pub const fn any() -> Self {
        Self { bits: [0; 4] }
    }

    /// A set containing exactly `channels` (duplicates are harmless).
    #[must_use]
    pub const fn from_channels(channels: &[u8]) -> Self {
        let mut bits = [0u64; 4];
        let mut i = 0;
        while i < channels.len() {
            let ch = channels[i];
            let word = (ch / 64) as usize;
            bits[word] |= 1u64 << (ch % 64);
            i += 1;
        }
        Self { bits }
    }

    /// Returns a copy with `channel` added.
    #[must_use]
    pub const fn with(self, channel: u8) -> Self {
        let mut bits = self.bits;
        let word = (channel / 64) as usize;
        bits[word] |= 1u64 << (channel % 64);
        Self { bits }
    }

    /// `true` when no channel was added (any channel allowed).
    #[must_use]
    pub const fn is_any(&self) -> bool {
        self.bits[0] == 0 && self.bits[1] == 0 && self.bits[2] == 0 && self.bits[3] == 0
    }

    /// `true` when `channel` is in the set (always `true` for [`ChannelSet::any`]).
    #[must_use]
    pub const fn allows(&self, channel: u8) -> bool {
        if self.is_any() {
            return true;
        }
        let word = (channel / 64) as usize;
        self.bits[word] & (1u64 << (channel % 64)) != 0
    }
}

impl fmt::Debug for ChannelSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_any() {
            return f.write_str("ChannelSet(any)");
        }
        let mut list = f.debug_set();
        let mut ch: u16 = 0;
        while ch <= u16::from(u8::MAX) {
            // `ch` is at most 255 here, so the cast is lossless.
            let c = ch as u8;
            if self.allows(c) {
                list.entry(&c);
            }
            ch += 1;
        }
        list.finish()
    }
}

/// A network the operator owns and expects to see.
///
/// `Debug` prints the SSID length and the number of BSSIDs, never the SSID
/// bytes. Findings reference a network by its index in
/// [`Policy::networks`], not by SSID.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KnownNetwork<'a> {
    /// Exact SSID octets (0–32). Longer values never match a frame.
    pub ssid: &'a [u8],
    /// Allowed BSSIDs. Empty: the BSSID check is skipped for this network.
    pub bssids: &'a [MacAddr],
    /// Expected security class.
    pub security: SecurityClass,
    /// Expected channels ([`ChannelSet::any`] skips the check).
    pub channels: ChannelSet,
    /// The network requires PMF: its beacons must advertise MFPR, and its
    /// allowlisted BSSIDs are treated as PMF-required for teardown checks.
    pub pmf_required: bool,
}

impl<'a> KnownNetwork<'a> {
    /// A network with no BSSID allowlist, any channel, PMF not required.
    #[must_use]
    pub const fn new(ssid: &'a [u8], security: SecurityClass) -> Self {
        Self {
            ssid,
            bssids: &[],
            security,
            channels: ChannelSet::any(),
            pmf_required: false,
        }
    }

    /// Sets the allowed BSSIDs.
    #[must_use]
    pub const fn with_bssids(mut self, bssids: &'a [MacAddr]) -> Self {
        self.bssids = bssids;
        self
    }

    /// Sets the expected channels.
    #[must_use]
    pub const fn with_channels(mut self, channels: ChannelSet) -> Self {
        self.channels = channels;
        self
    }

    /// Declares whether the network requires PMF.
    #[must_use]
    pub const fn with_pmf_required(mut self, required: bool) -> Self {
        self.pmf_required = required;
        self
    }

    /// `true` when `bssid` is allowlisted for this network.
    #[must_use]
    pub fn allows_bssid(&self, bssid: &MacAddr) -> bool {
        self.bssids.contains(bssid)
    }
}

impl fmt::Debug for KnownNetwork<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KnownNetwork")
            .field("ssid_len", &self.ssid.len())
            .field("bssid_count", &self.bssids.len())
            .field("security", &self.security)
            .field("channels", &self.channels)
            .field("pmf_required", &self.pmf_required)
            .finish()
    }
}

/// Where the "PMF required" knowledge for a BSS came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PmfSource {
    /// Listed in [`Policy::pmf_required_bssids`].
    Configured,
    /// Allowlisted BSSID of a [`KnownNetwork`] with `pmf_required`.
    KnownNetwork,
    /// The BSS's own most recent beacon/probe response advertised MFPR.
    Advertised,
}

impl fmt::Display for PmfSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Configured => "configured",
            Self::KnownNetwork => "known network",
            Self::Advertised => "advertised mfpr",
        })
    }
}

/// Detection policy supplied by the caller for each observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Policy<'a> {
    /// Allowlisted networks (evil-twin checks). Matching uses the first entry
    /// whose SSID equals the frame's SSID.
    pub networks: &'a [KnownNetwork<'a>],
    /// BSSIDs that require PMF regardless of what is advertised.
    pub pmf_required_bssids: &'a [MacAddr],
}

impl<'a> Policy<'a> {
    /// An empty policy: only stateless and per-BSS checks run.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            networks: &[],
            pmf_required_bssids: &[],
        }
    }

    /// Sets the allowlisted networks.
    #[must_use]
    pub const fn with_networks(mut self, networks: &'a [KnownNetwork<'a>]) -> Self {
        self.networks = networks;
        self
    }

    /// Sets the PMF-required BSSIDs.
    #[must_use]
    pub const fn with_pmf_required_bssids(mut self, bssids: &'a [MacAddr]) -> Self {
        self.pmf_required_bssids = bssids;
        self
    }

    /// The first network whose SSID equals `ssid`, with its index.
    /// Empty / all-zero SSIDs and SSIDs longer than [`SSID_MAX_LEN`] (32)
    /// octets never match.
    #[must_use]
    pub fn network_for_ssid(&self, ssid: &[u8]) -> Option<(usize, &KnownNetwork<'a>)> {
        if ssid.len() > SSID_MAX_LEN || ssid.iter().all(|&b| b == 0) {
            return None;
        }
        self.networks.iter().enumerate().find(|(_, n)| n.ssid == ssid)
    }

    /// Configured PMF requirement for `bssid` (not including advertised MFPR,
    /// which the detector tracks itself).
    #[must_use]
    pub fn configured_pmf(&self, bssid: &MacAddr) -> Option<PmfSource> {
        if self.pmf_required_bssids.contains(bssid) {
            return Some(PmfSource::Configured);
        }
        if self
            .networks
            .iter()
            .any(|n| n.pmf_required && n.allows_bssid(bssid))
        {
            return Some(PmfSource::KnownNetwork);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    const AP1: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 0x01]);
    const AP2: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 0x02]);
    const AP3: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 0x03]);

    #[test]
    fn channel_set_membership() {
        let any = ChannelSet::any();
        assert!(any.is_any());
        assert!(any.allows(0) && any.allows(255));
        let set = ChannelSet::from_channels(&[1, 6, 11, 64, 255]);
        assert!(!set.is_any());
        for ch in [1u8, 6, 11, 64, 255] {
            assert!(set.allows(ch), "{ch}");
        }
        for ch in [0u8, 2, 63, 65, 128, 254] {
            assert!(!set.allows(ch), "{ch}");
        }
        assert_eq!(ChannelSet::any().with(6).with(6), ChannelSet::from_channels(&[6]));
        assert_eq!(ChannelSet::from_channels(&[]), ChannelSet::any());
        assert_eq!(format!("{set:?}"), "{1, 6, 11, 64, 255}");
        assert_eq!(format!("{any:?}"), "ChannelSet(any)");
    }

    #[test]
    fn network_lookup_and_pmf() {
        static AP_LIST: [MacAddr; 1] = [AP1];
        let nets = [
            KnownNetwork::new(b"lab-net", SecurityClass::Rsn)
                .with_bssids(&AP_LIST)
                .with_pmf_required(true),
            KnownNetwork::new(b"lab-guest", SecurityClass::Open),
            KnownNetwork::new(b"lab-net", SecurityClass::Open), // shadowed duplicate
        ];
        let pmf = [AP3];
        let policy = Policy::new().with_networks(&nets).with_pmf_required_bssids(&pmf);
        let (idx, n) = policy.network_for_ssid(b"lab-net").unwrap();
        assert_eq!(idx, 0);
        assert_eq!(n.security, SecurityClass::Rsn);
        assert_eq!(policy.network_for_ssid(b"lab-guest").map(|(i, _)| i), Some(1));
        assert!(policy.network_for_ssid(b"lab-ne").is_none());
        assert!(policy.network_for_ssid(b"").is_none());
        assert!(policy.network_for_ssid(&[0, 0, 0]).is_none());
        assert_eq!(policy.configured_pmf(&AP1), Some(PmfSource::KnownNetwork));
        assert_eq!(policy.configured_pmf(&AP3), Some(PmfSource::Configured));
        assert_eq!(policy.configured_pmf(&AP2), None);
        assert!(nets[0].allows_bssid(&AP1));
        assert!(!nets[0].allows_bssid(&AP2));
        // Over-long (33-octet, invalid) SSIDs never match, even an identical entry.
        let long = [b'a'; 33];
        let long_nets = [KnownNetwork::new(&long, SecurityClass::Open)];
        let long_policy = Policy::new().with_networks(&long_nets);
        assert!(long_policy.network_for_ssid(&long).is_none());
        assert!(long_policy.network_for_ssid(&long[..32]).is_none()); // different SSID
    }

    #[test]
    fn debug_hides_ssid() {
        let n = KnownNetwork::new(b"lab-net", SecurityClass::Rsn);
        let s = format!("{n:?}");
        assert!(s.contains("ssid_len: 7"));
        assert!(!s.contains("lab"));
    }

    #[test]
    fn default_policy_is_empty() {
        let p = Policy::default();
        assert!(p.networks.is_empty());
        assert!(p.pmf_required_bssids.is_empty());
        assert_eq!(p, Policy::new());
    }
}
