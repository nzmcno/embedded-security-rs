//! Anomaly assessment of decoded NTP packets against RFC 5905 rules and an
//! explicit caller policy.

use core::fmt;

use crate::packet::{KissCode, LeapIndicator, Mode, NtpMessage, TimePacket};
use crate::time::{compute_measurement, Measurement, Timestamp};

/// Severity of a finding. Ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Informational; often benign.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

/// What was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// Version is not 3 or 4.
    UnsupportedVersion(u8),
    /// Mode 0 (reserved).
    ReservedMode,
    /// Kiss-o'-Death packet (stratum 0 with ASCII code, RFC 5905 §7.4).
    KissOfDeath(KissCode),
    /// Stratum 0 in a server-like packet without an ASCII kiss code.
    InvalidStratum,
    /// Stratum 16: the sender is unsynchronized.
    UnsynchronizedStratum,
    /// Stratum 17–255 (reserved).
    ReservedStratum(u8),
    /// Leap indicator 3 (unsynchronized) in a server-like, non-KoD packet.
    LeapUnsynchronized,
    /// Transmit timestamp is zero in a non-KoD packet of any mode (RFC 5905
    /// §8: packet invalid).
    ZeroTransmitTimestamp,
    /// Server response with a zero receive timestamp.
    ZeroReceiveTimestamp,
    /// Origin timestamp differs from the caller's transmit timestamp
    /// (RFC 5905 §8 "bogus" test: spoofed, replayed or stale response).
    OriginMismatch,
    /// An exchange was supplied but the packet is not a server response.
    UnexpectedMode(Mode),
    /// Computed round-trip delay is negative (inconsistent timestamps).
    NegativeDelay,
    /// |offset| exceeds the policy threshold.
    OffsetBeyondThreshold {
        /// Offset in milliseconds (positive: server ahead).
        offset_ms: i64,
    },
    /// Root distance (root delay / 2 + root dispersion) exceeds the policy
    /// threshold (RFC 5905 MAXDIST is 1 s).
    RootDistanceExceeded {
        /// Root distance in milliseconds.
        root_distance_ms: u64,
    },
    /// Extension fields / MAC framing could not be classified.
    MalformedTrailer,
    /// Mode 6 control message observed.
    ControlMessage {
        /// Opcode.
        opcode: u8,
        /// R bit.
        response: bool,
    },
    /// Mode 6 request with a state-changing opcode.
    ControlWriteRequest {
        /// Opcode.
        opcode: u8,
    },
    /// Mode 7 private message observed.
    PrivateMessage {
        /// Request code.
        request_code: u8,
        /// R bit.
        response: bool,
    },
    /// Mode 7 monlist request or response (amplification-capable;
    /// observation only, CVE-2013-5211).
    Monlist {
        /// `true` for a response, i.e. the sender answers monlist.
        response: bool,
    },
}

impl FindingKind {
    /// Default severity.
    pub fn severity(&self) -> Severity {
        match self {
            Self::KissOfDeath(k) if k.is_access_control() => Severity::Medium,
            Self::Monlist { response: true } | Self::OriginMismatch => Severity::High,
            Self::UnsynchronizedStratum
            | Self::LeapUnsynchronized
            | Self::OffsetBeyondThreshold { .. }
            | Self::ControlWriteRequest { .. }
            | Self::Monlist { response: false } => Severity::Medium,
            Self::ControlMessage { .. } | Self::PrivateMessage { .. } => Severity::Info,
            _ => Severity::Low,
        }
    }

    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedVersion(_) => "NTP-UNSUPPORTED-VERSION",
            Self::ReservedMode => "NTP-RESERVED-MODE",
            Self::KissOfDeath(_) => "NTP-KISS-OF-DEATH",
            Self::InvalidStratum => "NTP-INVALID-STRATUM",
            Self::UnsynchronizedStratum => "NTP-UNSYNCHRONIZED-STRATUM",
            Self::ReservedStratum(_) => "NTP-RESERVED-STRATUM",
            Self::LeapUnsynchronized => "NTP-LEAP-UNSYNCHRONIZED",
            Self::ZeroTransmitTimestamp => "NTP-ZERO-TRANSMIT",
            Self::ZeroReceiveTimestamp => "NTP-ZERO-RECEIVE",
            Self::OriginMismatch => "NTP-ORIGIN-MISMATCH",
            Self::UnexpectedMode(_) => "NTP-UNEXPECTED-MODE",
            Self::NegativeDelay => "NTP-NEGATIVE-DELAY",
            Self::OffsetBeyondThreshold { .. } => "NTP-OFFSET-BEYOND-THRESHOLD",
            Self::RootDistanceExceeded { .. } => "NTP-ROOT-DISTANCE-EXCEEDED",
            Self::MalformedTrailer => "NTP-MALFORMED-TRAILER",
            Self::ControlMessage { .. } => "NTP-CONTROL-MESSAGE",
            Self::ControlWriteRequest { .. } => "NTP-CONTROL-WRITE-REQUEST",
            Self::PrivateMessage { .. } => "NTP-PRIVATE-MESSAGE",
            Self::Monlist { .. } => "NTP-MONLIST",
        }
    }
}

/// A finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// What was found.
    pub kind: FindingKind,
}

impl Finding {
    /// Creates a finding.
    pub const fn new(kind: FindingKind) -> Self {
        Self { kind }
    }

    /// Shortcut for `self.kind.severity()`.
    pub fn severity(&self) -> Severity {
        self.kind.severity()
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.code())?;
        match self.kind {
            FindingKind::OffsetBeyondThreshold { offset_ms } => write!(f, " ({offset_ms} ms)"),
            FindingKind::RootDistanceExceeded { root_distance_ms } => {
                write!(f, " ({root_distance_ms} ms)")
            }
            FindingKind::UnsupportedVersion(v) | FindingKind::ReservedStratum(v) => {
                write!(f, " ({v})")
            }
            _ => Ok(()),
        }
    }
}

/// Caller-held timestamps of the request this packet answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Exchange {
    /// T1: transmit timestamp the caller put in its request.
    pub client_transmit: Timestamp,
    /// T4: caller clock when the response arrived.
    pub client_receive: Timestamp,
}

impl Exchange {
    /// Creates an exchange record.
    pub const fn new(client_transmit: Timestamp, client_receive: Timestamp) -> Self {
        Self {
            client_transmit,
            client_receive,
        }
    }
}

/// Caller policy for [`assess`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NtpPolicy {
    /// |offset| above this produces `OffsetBeyondThreshold`. Default 1000 ms.
    pub max_abs_offset_ms: u64,
    /// Root distance above this produces `RootDistanceExceeded`.
    /// Default 1000 ms (RFC 5905 MAXDIST).
    pub max_root_distance_ms: u64,
}

impl NtpPolicy {
    /// Defaults as documented on each field.
    pub const fn new() -> Self {
        Self {
            max_abs_offset_ms: 1000,
            max_root_distance_ms: 1000,
        }
    }

    /// Sets the offset threshold.
    pub const fn with_max_abs_offset_ms(self, max_abs_offset_ms: u64) -> Self {
        Self {
            max_abs_offset_ms,
            ..self
        }
    }

    /// Sets the root distance threshold.
    pub const fn with_max_root_distance_ms(self, max_root_distance_ms: u64) -> Self {
        Self {
            max_root_distance_ms,
            ..self
        }
    }
}

impl Default for NtpPolicy {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of [`assess`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report {
    /// Number of findings emitted (saturating).
    pub findings: u16,
    /// Highest severity emitted.
    pub highest: Option<Severity>,
    /// Offset/delay, when an exchange was supplied and the packet is a
    /// non-KoD server response whose origin matches and whose receive and
    /// transmit timestamps are non-zero.
    pub measurement: Option<Measurement>,
}

struct Emitter<'s> {
    sink: &'s mut dyn FnMut(Finding),
    report: Report,
}

impl Emitter<'_> {
    fn emit(&mut self, kind: FindingKind) {
        self.report.findings = self.report.findings.saturating_add(1);
        let s = kind.severity();
        self.report.highest = Some(self.report.highest.map_or(s, |h| h.max(s)));
        (self.sink)(Finding::new(kind));
    }
}

/// Assesses one decoded message.
///
/// `exchange` is the caller's own request/response timing (T1, T4). With it,
/// the packet must be a server response whose origin timestamp equals T1;
/// offset and delay are then computed (RFC 5905 §8) and compared with the
/// policy. Without it, only stateless checks run. Mode 6/7 packets are
/// reported as observations; nothing is ever sent in reply.
pub fn assess<F: FnMut(Finding)>(
    msg: &NtpMessage<'_>,
    exchange: Option<&Exchange>,
    policy: &NtpPolicy,
    mut on_finding: F,
) -> Report {
    let mut em = Emitter {
        sink: &mut on_finding,
        report: Report::default(),
    };
    match msg {
        NtpMessage::Control(c) => {
            em.emit(FindingKind::ControlMessage {
                opcode: c.opcode,
                response: c.response,
            });
            if !c.response && c.is_write_like() {
                em.emit(FindingKind::ControlWriteRequest { opcode: c.opcode });
            }
            if exchange.is_some() {
                em.emit(FindingKind::UnexpectedMode(Mode::Control));
            }
        }
        NtpMessage::Private(p) => {
            em.emit(FindingKind::PrivateMessage {
                request_code: p.request_code,
                response: p.response,
            });
            if p.is_monlist() {
                em.emit(FindingKind::Monlist {
                    response: p.response,
                });
            }
            if exchange.is_some() {
                em.emit(FindingKind::UnexpectedMode(Mode::Private));
            }
        }
        NtpMessage::Time(t) => assess_time(t, exchange, policy, &mut em),
    }
    em.report
}

fn assess_time(t: &TimePacket<'_>, exchange: Option<&Exchange>, policy: &NtpPolicy, em: &mut Emitter<'_>) {
    if !(3..=4).contains(&t.version) {
        em.emit(FindingKind::UnsupportedVersion(t.version));
    }
    if t.mode == Mode::Reserved {
        em.emit(FindingKind::ReservedMode);
    }
    if t.trailer_summary().is_malformed() {
        em.emit(FindingKind::MalformedTrailer);
    }
    let kod = t.kiss_code();
    let server_like = t.mode.is_server_like();
    if let Some(code) = kod {
        em.emit(FindingKind::KissOfDeath(code));
    } else if server_like {
        match t.stratum {
            0 => em.emit(FindingKind::InvalidStratum),
            16 => em.emit(FindingKind::UnsynchronizedStratum),
            s @ 17..=255 => em.emit(FindingKind::ReservedStratum(s)),
            _ => {}
        }
        if t.leap == LeapIndicator::Unsynchronized {
            em.emit(FindingKind::LeapUnsynchronized);
        }
        let distance_us = t.root_delay.to_micros() / 2 + t.root_dispersion.to_micros();
        let distance_ms = distance_us / 1000;
        if distance_ms > policy.max_root_distance_ms {
            em.emit(FindingKind::RootDistanceExceeded {
                root_distance_ms: distance_ms,
            });
        }
    }
    if kod.is_none() && t.transmit_ts.is_zero() {
        em.emit(FindingKind::ZeroTransmitTimestamp);
    }
    if kod.is_none() && t.mode == Mode::Server && t.receive_ts.is_zero() {
        em.emit(FindingKind::ZeroReceiveTimestamp);
    }

    let Some(x) = exchange else {
        return;
    };
    if t.mode != Mode::Server {
        em.emit(FindingKind::UnexpectedMode(t.mode));
    }
    // RFC 5905 §8: a response whose origin does not echo our transmit
    // timestamp is bogus. This also authenticates KoD packets weakly.
    if t.origin_ts != x.client_transmit {
        em.emit(FindingKind::OriginMismatch);
        return;
    }
    if kod.is_some()
        || t.mode != Mode::Server
        || t.receive_ts.is_zero()
        || t.transmit_ts.is_zero()
    {
        return;
    }
    let m = compute_measurement(x.client_transmit, t.receive_ts, t.transmit_ts, x.client_receive);
    em.report.measurement = Some(m);
    if m.delay.is_negative() {
        em.emit(FindingKind::NegativeDelay);
    }
    if m.offset.abs_millis() > policy.max_abs_offset_ms {
        em.emit(FindingKind::OffsetBeyondThreshold {
            offset_ms: m.offset.to_millis(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn severity_and_display() {
        assert_eq!(FindingKind::OriginMismatch.severity(), Severity::High);
        assert_eq!(FindingKind::KissOfDeath(KissCode::Rate).severity(), Severity::Medium);
        assert_eq!(FindingKind::KissOfDeath(KissCode::Step).severity(), Severity::Low);
        assert_eq!(FindingKind::Monlist { response: true }.severity(), Severity::High);
        assert_eq!(
            Finding::new(FindingKind::OffsetBeyondThreshold { offset_ms: -1500 }).to_string(),
            "NTP-OFFSET-BEYOND-THRESHOLD (-1500 ms)"
        );
    }

    #[test]
    fn policy_builders() {
        let p = NtpPolicy::new().with_max_abs_offset_ms(5).with_max_root_distance_ms(7);
        assert_eq!(p.max_abs_offset_ms, 5);
        assert_eq!(p.max_root_distance_ms, 7);
    }
}
