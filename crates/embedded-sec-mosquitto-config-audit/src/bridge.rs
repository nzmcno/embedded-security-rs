//! One bridge to another broker.

use crate::finding::{Finding, FindingKind, Findings, Location, Severity};
use crate::listener::is_this_machine;
use crate::text::{is_all_wildcards, plain_number, starts_with_level, word};
use crate::Version;

/// What the options of one bridge say. Holds no text of the input.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Bridge {
    /// The line with `connection`.
    pub(crate) place: Location,
    /// Whether all addresses are on this machine. `None` without an address.
    pub(crate) is_local: Option<bool>,
    pub(crate) has_topic: bool,
    /// `bridge_cafile` or `bridge_capath`.
    pub(crate) has_ca: bool,
    /// `bridge_certfile` or `bridge_keyfile`.
    pub(crate) has_certificate: bool,
    pub(crate) uses_os_certificates: bool,
    pub(crate) has_psk: bool,
    pub(crate) has_psk_identity: bool,
    /// The line with `bridge_insecure true`.
    pub(crate) insecure: Option<Location>,
}

impl Bridge {
    pub(crate) const fn new(place: Location) -> Self {
        Self {
            place,
            is_local: None,
            has_topic: false,
            has_ca: false,
            has_certificate: false,
            uses_os_certificates: false,
            has_psk: false,
            has_psk_identity: false,
            insecure: None,
        }
    }

    /// Reports what can only be said when all options are known.
    pub(crate) fn finish<const N: usize>(&self, findings: &mut Findings<N>) {
        let has_any_psk = self.has_psk || self.has_psk_identity;
        if self.is_local.is_none()
            || !self.has_topic
            || self.has_psk != self.has_psk_identity
            || (has_any_psk && (self.has_ca || self.has_certificate))
        {
            findings.report(Severity::Medium, FindingKind::BridgeIncomplete, self.place);
        }
        if self.has_ca || self.uses_os_certificates {
            if let Some(line) = self.insecure {
                let finding =
                    Finding::new(Severity::Medium, FindingKind::BridgeInsecure, self.place);
                findings.push(finding.related_to(Some(line)));
            }
        } else if !has_any_psk && self.is_local != Some(true) {
            // `bridge_certfile` alone does not switch on TLS.
            findings.report(Severity::Medium, FindingKind::BridgeWithoutTls, self.place);
        }
    }
}

/// Reads the value of `address`: whether all addresses are on this machine, or
/// `None` without an address.
pub(crate) fn addresses(mut rest: &[u8]) -> Option<bool> {
    let mut is_local = None;
    while let Some((address, next)) = word(rest) {
        if address.starts_with(b"#") {
            break;
        }
        is_local = Some(is_local.unwrap_or(true) && is_this_machine(host_of(address)));
        rest = next;
    }
    is_local
}

/// Cuts the port off `host`, `host:port`, `[address]` or `[address]:port`.
fn host_of(address: &[u8]) -> &[u8] {
    if let Some(inner) = address.strip_prefix(b"[") {
        return inner.split(|byte| *byte == b']').next().unwrap_or_default();
    }
    let mut parts = address.split(|byte| *byte == b':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(host), Some(_), None) => host,
        _ => address,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Topic {
    /// The other broker can write here.
    pub(crate) is_incoming: bool,
    pub(crate) is_everything: bool,
    /// The topics on this side begin with `$CONTROL/`.
    pub(crate) is_control: bool,
}

/// Reads the value of `topic`: a filter, a direction, a QoS, the prefix on this
/// side and the prefix on the other side. `None` if the broker refuses it.
pub(crate) fn topic(rest: &[u8], version: Version) -> Option<Topic> {
    let (mut filter, mut rest) = word(rest)?;
    let mut is_quoted = false;
    if matches!(version, Version::V2_1 | Version::Unknown) {
        // A filter with spaces. `""` stands for no filter.
        if let [b'"', first @ ..] = filter {
            if first.first() != Some(&b'"') {
                let end = rest.iter().position(|byte| *byte == b'"')?;
                filter = first;
                rest = rest.get(end.saturating_add(1)..).unwrap_or_default();
                is_quoted = true;
            }
        }
    }

    let mut is_incoming = false;
    let mut prefixes = [None; 2];
    if let Some((direction, next)) = word(rest) {
        is_incoming = if direction.eq_ignore_ascii_case(b"out") {
            false
        } else if direction.eq_ignore_ascii_case(b"in") || direction.eq_ignore_ascii_case(b"both") {
            true
        } else {
            return None;
        };
        if let Some((qos, mut next)) = word(next) {
            // A comment ends the list; the QoS is then 0.
            if qos.starts_with(b"#") {
                next = &[];
            } else if !matches!(plain_number(qos), Some(0..=2)) {
                return None;
            }
            for prefix in &mut prefixes {
                let Some((text, after)) = word(next) else {
                    break;
                };
                if text.starts_with(b"#") {
                    break;
                }
                *prefix = (text != b"\"\"").then_some(text);
                next = after;
            }
        }
    }

    let [local_prefix, remote_prefix] = prefixes;
    let is_empty = filter == b"\"\"";
    if is_empty && (local_prefix.is_none() || remote_prefix.is_none()) {
        return None;
    }
    let start = local_prefix.unwrap_or(filter);
    Some(Topic {
        is_incoming,
        is_everything: !is_quoted && local_prefix.is_none() && is_all_wildcards(filter),
        is_control: starts_with_level(start, b"$CONTROL"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        for (address, host) in [
            ("192.0.2.1", "192.0.2.1"),
            ("192.0.2.1:8883", "192.0.2.1"),
            ("broker.example:1883", "broker.example"),
            ("[::1]:8883", "::1"),
            ("[::1]", "::1"),
            ("::1", "::1"),
            ("2001:db8::1", "2001:db8::1"),
        ] {
            assert_eq!(host_of(address.as_bytes()), host.as_bytes());
        }
    }

    #[test]
    fn address_lists() {
        assert_eq!(addresses(b""), None);
        assert_eq!(addresses(b"# 127.0.0.1"), None);
        assert_eq!(addresses(b"127.0.0.1 [::1]:1883"), Some(true));
        assert_eq!(addresses(b"127.0.0.1 192.0.2.1"), Some(false));
        assert_eq!(addresses(b"192.0.2.1 127.0.0.1"), Some(false));
        assert_eq!(addresses(b"localhost # 192.0.2.1"), Some(true));
    }

    fn read(text: &str) -> Option<(bool, bool, bool)> {
        topic(text.as_bytes(), Version::V2_1)
            .map(|topic| (topic.is_incoming, topic.is_everything, topic.is_control))
    }

    #[test]
    fn topics() {
        for (text, expected) in [
            // Without a direction: out.
            ("#", (false, true, false)),
            ("# out", (false, true, false)),
            ("# IN", (true, true, false)),
            ("+/# both 1", (true, true, false)),
            ("# both 0 \"\" site/", (true, true, false)),
            ("# in 0 site/", (true, false, false)),
            ("# in # site/", (true, true, false)),
            ("a/# both 2", (true, false, false)),
            ("$CONTROL/# in", (true, false, true)),
            ("# in 0 $CONTROL/", (true, false, true)),
            ("\"\" in 0 a b", (true, false, false)),
            ("\"a b/#\" both 0", (true, false, false)),
        ] {
            assert_eq!(read(text), Some(expected), "{text}");
        }
        let refused = [
            "",
            "# inout",
            "# # comment",
            "# in 3",
            "# in x",
            "\"\"",
            "\"\" in 0 a",
            "\"a b",
        ];
        for text in refused {
            assert_eq!(read(text), None, "{text}");
        }
        // Quotes mean nothing to 2.0, so the second word is the direction.
        assert_eq!(topic(b"\"a b/#\" both 0", Version::V2_0), None);
    }
}
