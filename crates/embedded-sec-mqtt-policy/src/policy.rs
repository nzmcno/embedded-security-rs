//! Caller policy and stateless policy assessment.

use crate::topic::{has_sensitive_prefix, validate_topic_filter};
use crate::{ConnackStatus, FindingKind, Findings, Frame, Packet, ProtocolVersion};

/// Default maximum keep alive before [`FindingKind::KeepAliveExcessive`]
/// (one hour). A conservative deployment choice, not a protocol limit.
pub const DEFAULT_MAX_KEEP_ALIVE_SECS: u16 = 3_600;
/// Default QoS 2 publishes per window before [`FindingKind::Qos2Storm`].
pub const DEFAULT_QOS2_STORM_THRESHOLD: u32 = 100;
/// Default QoS 2 counting window in milliseconds.
pub const DEFAULT_QOS2_WINDOW_MS: u64 = 1_000;

/// Transport protection of the observed connection, as known by the caller
/// (e.g. TCP port 1883 without TLS vs. 8883 with TLS). The library cannot
/// infer this from MQTT bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Transport {
    /// No TLS (or TLS not verified by the caller).
    Plaintext,
    /// TLS-protected.
    Tls,
    /// Not known; no transport finding is produced.
    Unknown,
}

/// Caller-supplied metadata about the connection a packet belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ConnectionContext {
    /// Transport protection.
    pub transport: Transport,
    /// Protocol version negotiated by CONNECT (used to decode other packets).
    pub version: ProtocolVersion,
}

impl ConnectionContext {
    /// Creates a context.
    #[must_use]
    pub const fn new(transport: Transport, version: ProtocolVersion) -> Self {
        Self { transport, version }
    }
}

/// Explicit policy for [`assess_frame`] and
/// [`SessionMonitor`](crate::SessionMonitor).
///
/// Construct with [`MqttPolicy::new`] and adjust the public fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MqttPolicy<'p> {
    /// Report CONNECT without a user name ([`FindingKind::AnonymousConnect`]).
    pub flag_anonymous: bool,
    /// Report keep alive 0 ([`FindingKind::KeepAliveDisabled`]).
    pub flag_keep_alive_disabled: bool,
    /// Report keep alive above this value; `None` disables the check.
    pub max_keep_alive_secs: Option<u16>,
    /// Report Remaining Length above this value; `None` disables the check.
    pub max_remaining_length: Option<u32>,
    /// Report subscriptions to all topics and `$SYS` wildcards.
    pub flag_broad_subscriptions: bool,
    /// Topic prefixes on which retained messages are reported. Empty
    /// prefixes are ignored.
    pub sensitive_topic_prefixes: &'p [&'p str],
    /// QoS 2 publishes per window above which one
    /// [`FindingKind::Qos2Storm`] is reported per window; 0 disables.
    pub qos2_storm_threshold: u32,
    /// Window length for QoS 2 counting, milliseconds; 0 disables.
    pub qos2_window_ms: u64,
}

impl<'p> MqttPolicy<'p> {
    /// Default policy: every check enabled with the `DEFAULT_*` limits, no
    /// sensitive prefixes, no packet size limit.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            flag_anonymous: true,
            flag_keep_alive_disabled: true,
            max_keep_alive_secs: Some(DEFAULT_MAX_KEEP_ALIVE_SECS),
            max_remaining_length: None,
            flag_broad_subscriptions: true,
            sensitive_topic_prefixes: &[],
            qos2_storm_threshold: DEFAULT_QOS2_STORM_THRESHOLD,
            qos2_window_ms: DEFAULT_QOS2_WINDOW_MS,
        }
    }

    /// Sets the sensitive topic prefixes for retained-message checks.
    #[must_use]
    pub const fn with_sensitive_topic_prefixes(self, prefixes: &'p [&'p str]) -> Self {
        Self {
            sensitive_topic_prefixes: prefixes,
            ..self
        }
    }
}

impl Default for MqttPolicy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// For `$share/<group>/<filter>` returns `<filter>`; otherwise `filter`.
fn effective_filter(filter: &str) -> &str {
    match filter.strip_prefix("$share/").and_then(|rest| rest.split_once('/')) {
        Some((_group, inner)) => inner,
        None => filter,
    }
}

/// Evaluates one decoded frame against `policy` and caller metadata `ctx`.
///
/// Stateless: rate-based checks (QoS 2 storms) need
/// [`SessionMonitor`](crate::SessionMonitor). Returns the number of findings
/// produced (including any that did not fit into `findings`).
pub fn assess_frame<const N: usize>(
    frame: &Frame<'_>,
    ctx: &ConnectionContext,
    policy: &MqttPolicy<'_>,
    findings: &mut Findings<N>,
) -> u32 {
    let mut count: u32 = 0;
    let mut report = |kind: FindingKind| {
        findings.record(kind);
        count = count.saturating_add(1);
    };

    if let Some(max) = policy.max_remaining_length {
        if frame.header.remaining_length > max {
            report(FindingKind::OversizedPacket {
                remaining_length: frame.header.remaining_length,
            });
        }
    }

    match &frame.packet {
        Packet::Connect(c) => {
            let has_credentials = c.username_flag() || c.password_present;
            if ctx.transport == Transport::Plaintext {
                report(FindingKind::PlaintextTransport);
                if has_credentials {
                    report(FindingKind::CredentialsOverPlaintext);
                }
            }
            if policy.flag_anonymous && !c.username_flag() {
                report(FindingKind::AnonymousConnect);
            }
            if c.keep_alive_secs == 0 {
                if policy.flag_keep_alive_disabled {
                    report(FindingKind::KeepAliveDisabled);
                }
            } else if let Some(max) = policy.max_keep_alive_secs {
                if c.keep_alive_secs > max {
                    report(FindingKind::KeepAliveExcessive {
                        secs: c.keep_alive_secs,
                    });
                }
            }
            if let Some(will) = &c.will {
                if c.will_retain()
                    && has_sensitive_prefix(will.topic, policy.sensitive_topic_prefixes)
                {
                    report(FindingKind::RetainedWillOnSensitiveTopic);
                }
            }
        }
        Packet::Connack(c) => {
            let status = c.status();
            // Invalid codes are protocol violations, reported by validation.
            if !status.is_accepted() && !matches!(status, ConnackStatus::Invalid(_)) {
                report(FindingKind::ConnectionRefused(status));
            }
        }
        Packet::Publish(p) => {
            if p.retain() && has_sensitive_prefix(p.topic, policy.sensitive_topic_prefixes) {
                report(FindingKind::RetainedOnSensitiveTopic);
            }
        }
        Packet::Subscribe(s) => {
            if policy.flag_broad_subscriptions {
                for item in s.subscriptions() {
                    let Ok(sub) = item else {
                        break;
                    };
                    let Ok(shape) = validate_topic_filter(effective_filter(sub.filter)) else {
                        continue;
                    };
                    if shape.matches_all_topics {
                        report(FindingKind::SubscribeAllTopics);
                    }
                    if shape.sys_wildcard {
                        report(FindingKind::SysTopicWildcardSubscription);
                    }
                }
            }
        }
        Packet::Unsubscribe(_) | Packet::Other(_) => {}
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_filter_strips_share_group() {
        assert_eq!(effective_filter("$share/g1/#"), "#");
        assert_eq!(effective_filter("$share/g1/a/b"), "a/b");
        assert_eq!(effective_filter("$share/g1"), "$share/g1");
        assert_eq!(effective_filter("a/#"), "a/#");
    }

    #[test]
    fn policy_defaults() {
        let p = MqttPolicy::default();
        assert!(p.flag_anonymous);
        assert_eq!(p.max_keep_alive_secs, Some(DEFAULT_MAX_KEEP_ALIVE_SECS));
        assert!(p.sensitive_topic_prefixes.is_empty());
        let prefixes = ["cfg/"];
        let p = MqttPolicy::new().with_sensitive_topic_prefixes(&prefixes);
        assert_eq!(p.sensitive_topic_prefixes, &["cfg/"]);
    }
}
