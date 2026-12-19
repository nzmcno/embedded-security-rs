//! Caller policy and stateless policy assessment.

use crate::option::BlockValue;
use crate::{FindingKind, Findings, Message, MessageType, OptionKind};

/// Default largest acceptable block size (bytes) before
/// [`FindingKind::BlockSizeExceedsLimit`]. A deployment choice, not an RFC limit.
pub const DEFAULT_MAX_BLOCK_SIZE: u16 = 1_024;
/// Default limit on concurrently active Observe registrations.
pub const DEFAULT_MAX_OBSERVE_REGISTRATIONS: u16 = 8;

/// Caller-supplied metadata about how the datagram was observed. The library
/// cannot see addresses; the caller says whether the destination was multicast.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct MessageContext {
    /// The datagram was sent to a multicast group address.
    pub multicast_destination: bool,
}

impl MessageContext {
    /// Creates a context.
    #[must_use]
    pub const fn new(multicast_destination: bool) -> Self {
        Self {
            multicast_destination,
        }
    }
}

/// Explicit policy for [`assess_message`] and [`CoapMonitor`](crate::CoapMonitor).
///
/// Construct with [`CoapPolicy::new`] and adjust the public fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CoapPolicy<'p> {
    /// Requests and responses must carry the OSCORE option (RFC 8613).
    pub require_oscore: bool,
    /// Report Proxy-Uri / Proxy-Scheme use.
    pub flag_proxy_requests: bool,
    /// Expected Uri-Host (compared ASCII case-insensitively); `None` disables.
    pub expected_uri_host: Option<&'p str>,
    /// Largest acceptable block size; `None` disables.
    pub max_block_size: Option<u16>,
    /// Largest acceptable announced (Size1/Size2) or implied (block end
    /// offset) transfer size; `None` disables.
    pub max_transfer_size: Option<u32>,
    /// Largest number of active Observe registrations; `None` disables.
    pub max_observe_registrations: Option<u16>,
    /// Report repeated non-repeatable (RFC 7252 §5.4.5) or wrong-length
    /// (§5.4.3) **elective** options as [`FindingKind::ProtocolViolation`].
    ///
    /// `false` (default, RFC behaviour): such an occurrence is treated like an
    /// unrecognized elective option, i.e. ignored (§5.4.1), and recorded as an
    /// Info-level [`FindingKind::IgnoredElectiveOption`]. `true`: strict
    /// conformance auditing; it is a violation. Critical options are reported
    /// as violations either way. Read by
    /// [`validate_message_with_policy`](crate::validate_message_with_policy)
    /// and [`CoapMonitor`](crate::CoapMonitor); [`assess_message`] ignores it.
    pub strict_elective_options: bool,
}

impl<'p> CoapPolicy<'p> {
    /// Default policy: OSCORE not required, proxy use reported, no host
    /// check, `DEFAULT_*` limits, no transfer size limit, malformed elective
    /// options ignored as RFC 7252 §5.4.3/§5.4.5 require (Info note only).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            require_oscore: false,
            flag_proxy_requests: true,
            expected_uri_host: None,
            max_block_size: Some(DEFAULT_MAX_BLOCK_SIZE),
            max_transfer_size: None,
            max_observe_registrations: Some(DEFAULT_MAX_OBSERVE_REGISTRATIONS),
            strict_elective_options: false,
        }
    }

    /// Sets [`CoapPolicy::strict_elective_options`].
    #[must_use]
    pub const fn with_strict_elective_options(self, strict: bool) -> Self {
        Self {
            strict_elective_options: strict,
            ..self
        }
    }

    /// Sets the expected Uri-Host.
    #[must_use]
    pub const fn with_expected_uri_host(self, host: &'p str) -> Self {
        Self {
            expected_uri_host: Some(host),
            ..self
        }
    }

    /// Requires (or not) the OSCORE option.
    #[must_use]
    pub const fn with_required_oscore(self, required: bool) -> Self {
        Self {
            require_oscore: required,
            ..self
        }
    }
}

impl Default for CoapPolicy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Evaluates one parsed message against `policy` and caller metadata `ctx`.
///
/// Stateless: Observe registration counting needs
/// [`CoapMonitor`](crate::CoapMonitor). Returns the number of findings produced
/// (including any that did not fit into `findings`).
pub fn assess_message<const N: usize>(
    msg: &Message<'_>,
    ctx: &MessageContext,
    policy: &CoapPolicy<'_>,
    findings: &mut Findings<N>,
) -> u32 {
    let mut count: u32 = 0;
    let mut report = |kind: FindingKind| {
        findings.record(kind);
        count = count.saturating_add(1);
    };

    let code = msg.code();
    // RFC 8613: protected requests/responses carry the OSCORE option. Empty
    // messages (pings, ACKs, RSTs) cannot be protected and are exempt.
    if policy.require_oscore && !code.is_empty() && !msg.has_option(OptionKind::Oscore) {
        report(FindingKind::MissingOscore);
    }
    // RFC 7252 §8.1: multicast requests are Non-confirmable.
    if ctx.multicast_destination
        && msg.message_type() == MessageType::Confirmable
        && code.is_request()
    {
        report(FindingKind::ConfirmableMulticastRequest);
    }

    let mut proxy_reported = false;
    for item in msg.options() {
        let Ok(option) = item else {
            break;
        };
        let number = option.number;
        match option.kind() {
            OptionKind::ProxyUri | OptionKind::ProxyScheme => {
                if policy.flag_proxy_requests && !proxy_reported {
                    proxy_reported = true;
                    report(FindingKind::ProxyRequest);
                }
            }
            OptionKind::UriHost => {
                if let Some(expected) = policy.expected_uri_host {
                    if !option.value.eq_ignore_ascii_case(expected.as_bytes()) {
                        report(FindingKind::UriHostMismatch);
                    }
                }
            }
            OptionKind::Block1 | OptionKind::Block2 => {
                // SZX 7 has no size; it is a protocol violation reported by validation.
                let Some(block) = BlockValue::parse(option.value) else {
                    continue;
                };
                let Some(size) = block.block_size() else {
                    continue;
                };
                if let Some(max) = policy.max_block_size {
                    if size > max {
                        report(FindingKind::BlockSizeExceedsLimit { number, size });
                    }
                }
                if let Some(max) = policy.max_transfer_size {
                    let end = block
                        .offset()
                        .and_then(|o| o.checked_add(u32::from(size)))
                        .unwrap_or(u32::MAX);
                    if end > max {
                        report(FindingKind::TransferSizeExceedsLimit { number, size: end });
                    }
                }
            }
            OptionKind::Size1 | OptionKind::Size2 => {
                if let (Some(max), Some(size)) = (policy.max_transfer_size, option.uint_value()) {
                    if size > max {
                        report(FindingKind::TransferSizeExceedsLimit { number, size });
                    }
                }
            }
            _ => {}
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_builders() {
        let p = CoapPolicy::default();
        assert!(!p.require_oscore);
        assert_eq!(p.max_block_size, Some(DEFAULT_MAX_BLOCK_SIZE));
        let p = CoapPolicy::new()
            .with_expected_uri_host("sensor.example")
            .with_required_oscore(true);
        assert_eq!(p.expected_uri_host, Some("sensor.example"));
        assert!(p.require_oscore);
        assert!(!p.strict_elective_options);
        assert!(!CoapPolicy::default().strict_elective_options);
        assert!(CoapPolicy::new().with_strict_elective_options(true).strict_elective_options);
        assert!(!MessageContext::default().multicast_destination);
    }
}
