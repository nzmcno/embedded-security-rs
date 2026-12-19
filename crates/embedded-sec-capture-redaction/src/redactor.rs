//! Public entry point.

use core::fmt;

use crate::pseudonym::PseudonymKey;
use crate::walk::{self, Ctx};
use crate::{RedactionPolicy, RedactionReport};

type Walker = fn(&mut [u8], &mut Ctx<'_>) -> usize;

/// Applies a [`RedactionPolicy`] to frames in place.
///
/// Every method modifies `frame` in place and returns a [`RedactionReport`];
/// the redacted frame is `&frame[..report.new_len]`. Methods never panic and
/// never fail: anything that cannot be classified is handled by
/// [`RedactionPolicy::unparsed`] and described in [`RedactionReport::unparsed`].
///
/// ```rust,ignore
/// use embedded_sec_capture_redaction::{RedactionPolicy, Redactor};
///
/// let redactor = Redactor::new(RedactionPolicy::strict());
/// let report = redactor.ethernet(&mut frame);
/// export(&frame[..report.new_len]);
/// ```
#[derive(Clone, Copy)]
pub struct Redactor<'k> {
    policy: RedactionPolicy,
    key: Option<&'k PseudonymKey>,
}

impl Redactor<'static> {
    /// Creates a redactor without a pseudonymisation key. `Pseudonymize`
    /// actions fall back to zeroing.
    #[must_use]
    pub const fn new(policy: RedactionPolicy) -> Self {
        Self { policy, key: None }
    }
}

#[cfg(feature = "pseudonymize")]
impl<'k> Redactor<'k> {
    /// Creates a redactor that pseudonymises with `key`.
    #[must_use]
    pub const fn with_key(policy: RedactionPolicy, key: &'k PseudonymKey) -> Self {
        Self {
            policy,
            key: Some(key),
        }
    }
}

impl Redactor<'_> {
    /// The policy in use.
    #[must_use]
    pub const fn policy(&self) -> &RedactionPolicy {
        &self.policy
    }

    fn run(&self, frame: &mut [u8], walker: Walker) -> RedactionReport {
        let mut ctx = Ctx {
            policy: &self.policy,
            key: self.key,
            report: RedactionReport::new(frame.len()),
        };
        let new_len = walker(frame, &mut ctx);
        ctx.report.new_len = new_len.min(frame.len());
        ctx.report
    }

    /// Redacts an Ethernet II frame (`LINKTYPE_ETHERNET`), with up to two
    /// 802.1Q/802.1ad tags, carrying IPv4, IPv6 or ARP. The FCS, if present,
    /// is treated as payload.
    pub fn ethernet(&self, frame: &mut [u8]) -> RedactionReport {
        self.run(frame, walk::ethernet)
    }

    /// Redacts an IEEE 802.11 MAC frame (`LINKTYPE_IEEE802_11`). Data frames
    /// with an RFC 1042 LLC/SNAP header are walked into IPv4/IPv6/ARP.
    pub fn ieee80211(&self, frame: &mut [u8]) -> RedactionReport {
        self.run(frame, ieee80211_at_start)
    }

    /// Redacts a radiotap header followed by an IEEE 802.11 frame
    /// (`LINKTYPE_IEEE802_11_RADIOTAP`). The radiotap header is kept verbatim.
    pub fn radiotap(&self, frame: &mut [u8]) -> RedactionReport {
        self.run(frame, walk::radiotap)
    }

    /// Redacts a raw IPv4 or IPv6 packet (`LINKTYPE_RAW`, `LINKTYPE_IPV4`,
    /// `LINKTYPE_IPV6`).
    pub fn raw_ip(&self, frame: &mut [u8]) -> RedactionReport {
        self.run(frame, walk::raw_ip)
    }
}

fn ieee80211_at_start(frame: &mut [u8], ctx: &mut Ctx<'_>) -> usize {
    walk::ieee80211(frame, 0, ctx)
}

impl fmt::Debug for Redactor<'_> {
    // Never print key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redactor")
            .field("policy", &self.policy)
            .field("keyed", &self.key.is_some())
            .finish()
    }
}
