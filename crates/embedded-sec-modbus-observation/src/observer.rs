//! Stateful passive observer: policy evaluation, request/response pairing and per-unit
//! exception-storm counters, all in fixed capacity.

use crate::error::{saturate_len, Error};
use crate::finding::{Finding, Findings};
use crate::function::{FunctionCategory, EXCEPTION_BIT};
use crate::pdu::Pdu;
use crate::policy::{Direction, ObservationPolicy};
use crate::rtu::{is_reserved_address, parse_rtu_adu, RtuAdu, BROADCAST_ADDRESS};
use crate::tcp::{parse_tcp_adu, TcpAdu};
use crate::validate::{
    check_request, check_response, diagnostics_sub_function, ExpectedResponse,
    STATE_CHANGING_DIAGNOSTICS,
};

/// Pairing key: MBAP transaction id (TCP) or `None` (RTU, one outstanding request per address).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PairKey {
    transaction_id: Option<u16>,
    unit: u8,
}

#[derive(Debug, Clone, Copy)]
struct Pending {
    key: PairKey,
    function: u8,
    expected: ExpectedResponse,
    seen_us: u64,
}

#[derive(Debug, Clone, Copy)]
struct UnitWindow {
    unit: u8,
    window_start_us: u64,
    count: u16,
}

/// Cumulative counters (all saturating).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Stats {
    /// Frames passed to the observer.
    pub frames: u32,
    /// Frames that failed structural parsing.
    pub malformed: u32,
    /// Requests observed.
    pub requests: u32,
    /// Responses observed (including exceptions).
    pub responses: u32,
    /// Exception responses observed.
    pub exceptions: u32,
    /// Responses matched to a pending request.
    pub matched: u32,
    /// Responses without a pending request.
    pub unmatched: u32,
    /// Pending requests expired or replaced without a response.
    pub unanswered: u32,
    /// Pending requests evicted because the table was full.
    pub evicted: u32,
    /// Exceptions from units that did not fit in the per-unit table.
    pub untracked_units: u32,
    /// Findings that did not fit in a [`Findings`] value.
    pub findings_dropped: u32,
}

/// Transport-independent view of one frame passed to the core logic.
struct Frame<'p, 'a> {
    unit: u8,
    transaction_id: Option<u16>,
    pdu: &'p Pdu<'a>,
    serial: bool,
}

/// Passive Modbus observer with `UNITS` per-unit exception windows and `PENDING` pairing
/// slots.
///
/// RAM estimate (not measured): about `24 × PENDING + 24 × UNITS + 72` bytes.
/// `Observer<16, 32>` is about 1.2 KiB.
#[derive(Debug, Clone)]
pub struct Observer<const UNITS: usize, const PENDING: usize> {
    policy: ObservationPolicy,
    pending: [Option<Pending>; PENDING],
    units: [Option<UnitWindow>; UNITS],
    stats: Stats,
}

impl<const UNITS: usize, const PENDING: usize> Observer<UNITS, PENDING> {
    /// Create an observer with the given policy.
    #[must_use]
    pub const fn new(policy: ObservationPolicy) -> Self {
        Self {
            policy,
            pending: [None; PENDING],
            units: [None; UNITS],
            stats: Stats {
                frames: 0,
                malformed: 0,
                requests: 0,
                responses: 0,
                exceptions: 0,
                matched: 0,
                unmatched: 0,
                unanswered: 0,
                evicted: 0,
                untracked_units: 0,
                findings_dropped: 0,
            },
        }
    }

    /// The active policy.
    #[must_use]
    pub const fn policy(&self) -> &ObservationPolicy {
        &self.policy
    }

    /// Cumulative counters.
    #[must_use]
    pub const fn stats(&self) -> &Stats {
        &self.stats
    }

    /// Number of requests currently awaiting a response.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.iter().filter(|p| p.is_some()).count()
    }

    /// Forget all pending requests and exception windows (statistics are kept).
    pub fn clear_state(&mut self) {
        self.pending = [None; PENDING];
        self.units = [None; UNITS];
    }

    /// Observe exactly one Modbus TCP ADU in `bytes`.
    ///
    /// Parse failures and trailing bytes are reported as [`Finding::Malformed`]. Use
    /// [`parse_tcp_adu`] plus [`Observer::observe_tcp_adu`] for segments that carry several
    /// ADUs.
    pub fn observe_tcp(&mut self, bytes: &[u8], direction: Direction, now_us: u64) -> Findings {
        match parse_tcp_adu(bytes) {
            Ok((adu, rest)) if rest.is_empty() => self.observe_tcp_adu(&adu, direction, now_us),
            Ok((_, rest)) => self.malformed(
                Error::TrailingBytes {
                    extra: saturate_len(rest.len()),
                },
                now_us,
            ),
            Err(e) => self.malformed(e, now_us),
        }
    }

    /// Observe one parsed Modbus TCP ADU.
    pub fn observe_tcp_adu(
        &mut self,
        adu: &TcpAdu<'_>,
        direction: Direction,
        now_us: u64,
    ) -> Findings {
        let frame = Frame {
            unit: adu.header().unit_id,
            transaction_id: Some(adu.header().transaction_id),
            pdu: adu.pdu(),
            serial: false,
        };
        self.observe_frame(&frame, direction, now_us)
    }

    /// Observe exactly one Modbus RTU ADU (CRC is verified; failures become
    /// [`Finding::Malformed`]).
    pub fn observe_rtu(&mut self, bytes: &[u8], direction: Direction, now_us: u64) -> Findings {
        match parse_rtu_adu(bytes) {
            Ok(adu) => self.observe_rtu_adu(&adu, direction, now_us),
            Err(e) => self.malformed(e, now_us),
        }
    }

    /// Observe one parsed Modbus RTU ADU.
    pub fn observe_rtu_adu(
        &mut self,
        adu: &RtuAdu<'_>,
        direction: Direction,
        now_us: u64,
    ) -> Findings {
        let frame = Frame {
            unit: adu.address(),
            transaction_id: None,
            pdu: adu.pdu(),
            serial: true,
        };
        self.observe_frame(&frame, direction, now_us)
    }

    fn malformed(&mut self, error: Error, now_us: u64) -> Findings {
        let mut out = Findings::new();
        self.stats.frames = self.stats.frames.saturating_add(1);
        self.expire(now_us, &mut out);
        self.stats.malformed = self.stats.malformed.saturating_add(1);
        out.push(Finding::Malformed(error));
        self.finish(out)
    }

    fn finish(&mut self, out: Findings) -> Findings {
        self.stats.findings_dropped = self
            .stats
            .findings_dropped
            .saturating_add(u32::from(out.dropped()));
        out
    }

    fn observe_frame(&mut self, frame: &Frame<'_, '_>, direction: Direction, now_us: u64) -> Findings {
        let mut out = Findings::new();
        self.stats.frames = self.stats.frames.saturating_add(1);
        self.expire(now_us, &mut out);

        let raw = frame.pdu.raw_function();
        // Function code 0 is never valid; a request may not carry the exception bit.
        if raw == 0 || (direction == Direction::Request && raw & EXCEPTION_BIT != 0) {
            self.stats.malformed = self.stats.malformed.saturating_add(1);
            out.push(Finding::Malformed(Error::InvalidFunctionCode(raw)));
            return self.finish(out);
        }
        if frame.serial && is_reserved_address(frame.unit) {
            out.push(Finding::ReservedAddress {
                address: frame.unit,
            });
        }
        match direction {
            Direction::Request => self.on_request(frame, now_us, &mut out),
            Direction::Response => self.on_response(frame, now_us, &mut out),
        }
        self.finish(out)
    }

    fn on_request(&mut self, frame: &Frame<'_, '_>, now_us: u64, out: &mut Findings) {
        self.stats.requests = self.stats.requests.saturating_add(1);
        let pdu = frame.pdu;
        let raw = pdu.raw_function();
        let category = pdu.category();

        let expected = match check_request(pdu) {
            Ok(expected) => expected,
            Err(issue) => {
                out.push(Finding::InvalidRequest {
                    unit: frame.unit,
                    function: raw,
                    issue,
                });
                ExpectedResponse::Unchecked
            }
        };
        if !self.policy.permitted.contains(raw) {
            out.push(Finding::FunctionNotPermitted {
                unit: frame.unit,
                function: raw,
                category,
            });
        }
        let broadcast = frame.unit == BROADCAST_ADDRESS;
        if broadcast && category == FunctionCategory::Write {
            out.push(Finding::BroadcastWrite { function: raw });
        }
        if let Some(sub) = diagnostics_sub_function(pdu) {
            if STATE_CHANGING_DIAGNOSTICS.contains(&sub) {
                out.push(Finding::StateChangingDiagnostic {
                    unit: frame.unit,
                    sub_function: sub,
                });
            }
        }
        // Serial broadcasts are never answered (Serial Line V1.02 §2.1), so do not wait for one.
        if frame.serial && broadcast {
            return;
        }
        self.insert_pending(
            Pending {
                key: PairKey {
                    transaction_id: frame.transaction_id,
                    unit: frame.unit,
                },
                function: raw,
                expected,
                seen_us: now_us,
            },
            out,
        );
    }

    fn insert_pending(&mut self, entry: Pending, out: &mut Findings) {
        // Same key already pending: TCP reuse of a live transaction id is suspicious; on RTU a
        // new request to the same address means the previous one went unanswered.
        if let Some(slot) = self
            .pending
            .iter_mut()
            .find(|p| p.is_some_and(|p| p.key == entry.key))
        {
            match entry.key.transaction_id {
                Some(transaction_id) => {
                    out.push(Finding::DuplicateTransaction {
                        unit: entry.key.unit,
                        transaction_id,
                    });
                }
                None => self.stats.unanswered = self.stats.unanswered.saturating_add(1),
            }
            *slot = Some(entry);
            return;
        }
        if let Some(slot) = self.pending.iter_mut().find(|p| p.is_none()) {
            *slot = Some(entry);
            return;
        }
        // Full: evict the oldest entry. With PENDING == 0 nothing is stored.
        let oldest = self
            .pending
            .iter_mut()
            .min_by_key(|p| p.map_or(u64::MAX, |p| p.seen_us));
        if let Some(slot) = oldest {
            *slot = Some(entry);
            self.stats.evicted = self.stats.evicted.saturating_add(1);
        }
        out.push(Finding::PairingTableFull {
            capacity: saturate_len(PENDING),
        });
    }

    fn on_response(&mut self, frame: &Frame<'_, '_>, now_us: u64, out: &mut Findings) {
        self.stats.responses = self.stats.responses.saturating_add(1);
        let pdu = frame.pdu;
        let raw = pdu.raw_function();
        let function = raw & !EXCEPTION_BIT;
        let key = PairKey {
            transaction_id: frame.transaction_id,
            unit: frame.unit,
        };
        let pending = self.take_pending(key);

        let expected = match pending {
            // Only compare shapes when the response answers the same function.
            Some(p) if p.function == function => p.expected,
            _ => ExpectedResponse::Unchecked,
        };
        if let Err(issue) = check_response(pdu, expected) {
            out.push(Finding::InvalidResponse {
                unit: frame.unit,
                function: raw,
                issue,
            });
        }
        match pending {
            None => {
                self.stats.unmatched = self.stats.unmatched.saturating_add(1);
                out.push(Finding::UnmatchedResponse {
                    unit: frame.unit,
                    transaction_id: frame.transaction_id,
                });
            }
            Some(p) => {
                self.stats.matched = self.stats.matched.saturating_add(1);
                if p.function != function {
                    out.push(Finding::ResponseFunctionMismatch {
                        unit: frame.unit,
                        expected: p.function,
                        observed: function,
                    });
                }
            }
        }
        if pdu.is_exception() {
            self.stats.exceptions = self.stats.exceptions.saturating_add(1);
            if let Some(code) = pdu.exception_code() {
                out.push(Finding::ExceptionResponse {
                    unit: frame.unit,
                    function,
                    code,
                });
            }
            self.count_exception(frame.unit, now_us, out);
        }
    }

    fn take_pending(&mut self, key: PairKey) -> Option<Pending> {
        let slot = self
            .pending
            .iter_mut()
            .find(|p| p.is_some_and(|p| p.key == key))?;
        slot.take()
    }

    fn count_exception(&mut self, unit: u8, now_us: u64, out: &mut Findings) {
        let threshold = self.policy.exception_storm_threshold;
        if threshold == 0 {
            return;
        }
        let window = self.policy.exception_window_us;
        let index = match self
            .units
            .iter()
            .position(|w| w.is_some_and(|w| w.unit == unit))
        {
            Some(i) => i,
            None => {
                let Some(i) = self.units.iter().position(Option::is_none) else {
                    self.stats.untracked_units = self.stats.untracked_units.saturating_add(1);
                    return;
                };
                i
            }
        };
        let Some(slot) = self.units.get_mut(index) else {
            return;
        };
        let entry = slot.get_or_insert(UnitWindow {
            unit,
            window_start_us: now_us,
            count: 0,
        });
        // A clock that goes backwards gives a 0 elapsed time and keeps the current window.
        if now_us.saturating_sub(entry.window_start_us) > window {
            entry.window_start_us = now_us;
            entry.count = 0;
        }
        entry.count = entry.count.saturating_add(1);
        // Report exactly once per window, when the threshold is reached.
        if entry.count == threshold {
            out.push(Finding::ExceptionStorm {
                unit,
                count: entry.count,
            });
        }
    }

    fn expire(&mut self, now_us: u64, out: &mut Findings) {
        let timeout = self.policy.response_timeout_us;
        if timeout == 0 {
            return;
        }
        let mut expired: u16 = 0;
        for slot in &mut self.pending {
            if slot.is_some_and(|p| now_us.saturating_sub(p.seen_us) > timeout) {
                *slot = None;
                expired = expired.saturating_add(1);
            }
        }
        if expired > 0 {
            self.stats.unanswered = self.stats.unanswered.saturating_add(u32::from(expired));
            out.push(Finding::RequestsTimedOut { count: expired });
        }
    }
}

impl<const UNITS: usize, const PENDING: usize> Default for Observer<UNITS, PENDING> {
    fn default() -> Self {
        Self::new(ObservationPolicy::read_only())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::function::ExceptionCode;
    use crate::validate::FieldIssue;

    type Obs = Observer<4, 4>;

    // FC3 request, txn 1, unit 0x11, start 0x006B, qty 3.
    const REQ: [u8; 12] = [
        0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x11, 0x03, 0x00, 0x6B, 0x00, 0x03,
    ];
    // Matching response: byte count 6, registers 0x022B 0x0000 0x0064.
    const RESP: [u8; 15] = [
        0x00, 0x01, 0x00, 0x00, 0x00, 0x09, 0x11, 0x03, 0x06, 0x02, 0x2B, 0x00, 0x00, 0x00,
        0x64,
    ];

    #[test]
    fn clean_read_pair_has_no_findings() {
        let mut o = Obs::default();
        assert!(o.observe_tcp(&REQ, Direction::Request, 0).is_empty());
        assert_eq!(o.pending_len(), 1);
        assert!(o.observe_tcp(&RESP, Direction::Response, 10).is_empty());
        assert_eq!(o.pending_len(), 0);
        assert_eq!(o.stats().matched, 1);
    }

    #[test]
    fn invalid_function_code_zero() {
        let mut o = Obs::default();
        let f = o.observe_tcp(&[0, 1, 0, 0, 0, 2, 1, 0x00], Direction::Request, 0);
        assert_eq!(
            f.iter().next(),
            Some(&Finding::Malformed(Error::InvalidFunctionCode(0)))
        );
    }

    #[test]
    fn exception_bit_in_request_is_malformed() {
        let mut o = Obs::default();
        let f = o.observe_tcp(&[0, 1, 0, 0, 0, 3, 1, 0x83, 0x02], Direction::Request, 0);
        assert_eq!(
            f.iter().next(),
            Some(&Finding::Malformed(Error::InvalidFunctionCode(0x83)))
        );
        assert_eq!(o.pending_len(), 0);
    }

    #[test]
    fn trailing_bytes_reported() {
        let mut o = Obs::default();
        let mut buf = [0u8; 13];
        buf[..12].copy_from_slice(&REQ);
        let f = o.observe_tcp(&buf, Direction::Request, 0);
        assert!(f
            .iter()
            .any(|x| *x == Finding::Malformed(Error::TrailingBytes { extra: 1 })));
    }

    #[test]
    fn response_byte_count_mismatch_with_request() {
        let mut o = Obs::default();
        o.observe_tcp(&REQ, Direction::Request, 0);
        // Response claims 4 bytes (2 registers) while 3 were requested.
        let resp = [
            0x00, 0x01, 0x00, 0x00, 0x00, 0x07, 0x11, 0x03, 0x04, 0x00, 0x01, 0x00, 0x02,
        ];
        let f = o.observe_tcp(&resp, Direction::Response, 1);
        assert!(f.iter().any(|x| *x
            == Finding::InvalidResponse {
                unit: 0x11,
                function: 3,
                issue: FieldIssue::ByteCountMismatch { declared: 4, expected: 6 },
            }));
    }

    #[test]
    fn duplicate_transaction() {
        let mut o = Obs::default();
        o.observe_tcp(&REQ, Direction::Request, 0);
        let f = o.observe_tcp(&REQ, Direction::Request, 1);
        assert!(f.iter().any(|x| *x
            == Finding::DuplicateTransaction {
                unit: 0x11,
                transaction_id: 1
            }));
        assert_eq!(o.pending_len(), 1);
    }

    #[test]
    fn timeout_expires_pending() {
        let mut o = Obs::default(); // 1 s timeout
        o.observe_tcp(&REQ, Direction::Request, 0);
        // Exactly at the timeout: not yet expired (strictly greater is required).
        let f = o.observe_tcp(&RESP, Direction::Response, 1_000_000);
        assert!(f.is_empty());
        o.observe_tcp(&REQ, Direction::Request, 2_000_000);
        let f = o.observe_tcp(&RESP, Direction::Response, 3_000_001);
        assert!(f.iter().any(|x| *x == Finding::RequestsTimedOut { count: 1 }));
        assert!(f.contains_code("MODBUS-UNMATCHED-RESPONSE"));
    }

    #[test]
    fn zero_capacity_tables_do_not_panic() {
        let mut o: Observer<0, 0> = Observer::default();
        let f = o.observe_tcp(&REQ, Direction::Request, 0);
        assert!(f.contains_code("MODBUS-PAIRING-TABLE-FULL"));
        // Exception from an untracked unit.
        let f = o.observe_tcp(&[0, 1, 0, 0, 0, 3, 0x11, 0x83, 0x02], Direction::Response, 1);
        assert!(f.iter().any(|x| *x
            == Finding::ExceptionResponse {
                unit: 0x11,
                function: 3,
                code: ExceptionCode::IllegalDataAddress
            }));
        assert_eq!(o.stats().untracked_units, 1);
    }
}
