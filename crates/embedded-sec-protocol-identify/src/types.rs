//! Public value types: protocols, confidence, transport, input, evidence.

use core::fmt;

/// Transport carrying the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// TCP stream (payload = first bytes of one direction, in order).
    Tcp,
    /// UDP datagram (payload = start of one datagram).
    Udp,
}

/// Protocols this crate can identify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Protocol {
    /// TLS record layer (RFC 8446 / RFC 5246).
    Tls,
    /// SSH identification string (RFC 4253 §4.2).
    Ssh,
    /// HTTP/1.x request or response (RFC 9112).
    Http1,
    /// HTTP/2 connection preface (RFC 9113 §3.4).
    Http2,
    /// DNS over UDP (RFC 1035 §4.1).
    Dns,
    /// MQTT CONNECT (MQTT 3.1 / 3.1.1 / 5.0).
    Mqtt,
    /// Modbus/TCP MBAP header.
    ModbusTcp,
    /// CoAP (RFC 7252).
    Coap,
    /// NTP (RFC 5905).
    Ntp,
    /// SSDP request (UPnP Device Architecture).
    Ssdp,
    /// SMB2/3 over Direct TCP (MS-SMB2).
    Smb2,
    /// RDP connection sequence start: TPKT + X.224 (RFC 1006, MS-RDPBCGR).
    Rdp,
    /// DHCP (RFC 2131 with the RFC 2132 magic cookie).
    Dhcp,
    /// STUN (RFC 8489).
    Stun,
    /// QUIC version 1 long header (RFC 9000 §17.2).
    Quic,
}

impl Protocol {
    /// Number of supported protocols.
    pub const COUNT: usize = 15;

    /// Every protocol, in matcher table order.
    pub const ALL: [Protocol; Self::COUNT] = [
        Self::Tls,
        Self::Ssh,
        Self::Http1,
        Self::Http2,
        Self::Dns,
        Self::Mqtt,
        Self::ModbusTcp,
        Self::Coap,
        Self::Ntp,
        Self::Ssdp,
        Self::Smb2,
        Self::Rdp,
        Self::Dhcp,
        Self::Stun,
        Self::Quic,
    ];

    /// Short stable name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Ssh => "ssh",
            Self::Http1 => "http/1",
            Self::Http2 => "http/2",
            Self::Dns => "dns",
            Self::Mqtt => "mqtt",
            Self::ModbusTcp => "modbus-tcp",
            Self::Coap => "coap",
            Self::Ntp => "ntp",
            Self::Ssdp => "ssdp",
            Self::Smb2 => "smb2",
            Self::Rdp => "rdp",
            Self::Dhcp => "dhcp",
            Self::Stun => "stun",
            Self::Quic => "quic",
        }
    }

    /// Bit position used by [`crate::MatcherSet`] (`0..COUNT`).
    pub(crate) const fn bit(self) -> u32 {
        match self {
            Self::Tls => 0,
            Self::Ssh => 1,
            Self::Http1 => 2,
            Self::Http2 => 3,
            Self::Dns => 4,
            Self::Mqtt => 5,
            Self::ModbusTcp => 6,
            Self::Coap => 7,
            Self::Ntp => 8,
            Self::Ssdp => 9,
            Self::Smb2 => 10,
            Self::Rdp => 11,
            Self::Dhcp => 12,
            Self::Stun => 13,
            Self::Quic => 14,
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// How strongly the bytes support the identification.
///
/// Ordered `Low < Medium < High < Certain`.
///
/// - `Certain`: a fixed multi-byte magic sequence defined by the specification
///   matched exactly (HTTP/2 preface, SSH identification string).
/// - `High`: several independent structural constraints including a fixed
///   magic/version field.
/// - `Medium`: structural plausibility with only short fixed values.
/// - `Low`: weak constraints; also consistent with other protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// Weak evidence.
    Low,
    /// Plausible structure.
    Medium,
    /// Strong structural evidence.
    High,
    /// Exact specification-defined magic.
    Certain,
}

/// Which rule matched and which bytes were decisive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Evidence {
    /// Short static description of the rule (with the cited section).
    pub rule: &'static str,
    /// Start offset of the decisive bytes in the payload.
    pub start: usize,
    /// End offset (exclusive); always `<= payload.len()`.
    pub end: usize,
    /// A decoded field, protocol-specific (see `docs/design.md`), e.g. the TLS
    /// record version or MQTT protocol level.
    pub value: Option<u32>,
}

impl Evidence {
    pub(crate) const fn new(rule: &'static str, start: usize, end: usize, value: Option<u32>) -> Self {
        Self {
            rule,
            start,
            end,
            value,
        }
    }
}

/// A positive identification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Match {
    /// Identified protocol.
    pub protocol: Protocol,
    /// Confidence level.
    pub confidence: Confidence,
    /// Evidence for the match.
    pub evidence: Evidence,
    /// Whether the caller's port hint is a well-known port of this protocol.
    /// `None` without a port hint. Informational only: it never creates or
    /// changes a match, it only breaks ties in ranking.
    pub port_hint_consistent: Option<bool>,
}

/// Payload plus optional context.
///
/// `Debug` prints only the payload length, never payload bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Input<'a> {
    payload: &'a [u8],
    transport: Option<Transport>,
    port_hint: Option<u16>,
}

impl<'a> Input<'a> {
    /// Payload only (transport and port unknown).
    #[must_use]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self {
            payload,
            transport: None,
            port_hint: None,
        }
    }

    /// Sets the transport; matchers for other transports are skipped.
    #[must_use]
    pub const fn with_transport(mut self, transport: Transport) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Sets a port hint (preferably the server-side port). Never evidence.
    #[must_use]
    pub const fn with_port_hint(mut self, port: u16) -> Self {
        self.port_hint = Some(port);
        self
    }

    /// The payload.
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// The transport, if known.
    #[must_use]
    pub const fn transport(&self) -> Option<Transport> {
        self.transport
    }

    /// The port hint, if any.
    #[must_use]
    pub const fn port_hint(&self) -> Option<u16> {
        self.port_hint
    }
}

impl fmt::Debug for Input<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Input")
            .field("payload_len", &self.payload.len())
            .field("transport", &self.transport)
            .field("port_hint", &self.port_hint)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_are_unique_and_follow_table_order() {
        for (index, protocol) in Protocol::ALL.iter().enumerate() {
            assert_eq!(protocol.bit() as usize, index);
        }
    }

    #[test]
    fn confidence_order() {
        assert!(Confidence::Low < Confidence::Medium);
        assert!(Confidence::Medium < Confidence::High);
        assert!(Confidence::High < Confidence::Certain);
    }

    #[test]
    fn input_debug_hides_payload() {
        let input = Input::new(b"secret-token").with_port_hint(80);
        let rendered = std::format!("{input:?}");
        assert!(!rendered.contains("secret"));
        assert!(rendered.contains("payload_len: 12"));
    }

    #[test]
    fn names_are_distinct() {
        for a in Protocol::ALL {
            for b in Protocol::ALL {
                if a != b {
                    assert_ne!(a.name(), b.name());
                }
            }
        }
    }
}
