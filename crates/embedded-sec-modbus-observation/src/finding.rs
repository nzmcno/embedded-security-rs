//! Typed findings and the bounded per-frame finding container.

use core::fmt;

use crate::error::Error;
use crate::function::{ExceptionCode, FunctionCategory};
use crate::validate::FieldIssue;

/// Severity of a finding. The ranking is advisory: what a finding means depends on the site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

/// What kind of evidence a finding represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FindingClass {
    /// The frame violates the specification.
    Malformed,
    /// The frame is valid but outside the caller's policy.
    PolicyViolation,
    /// Heuristic or advisory; may be benign.
    Advisory,
}

/// One observation finding. Findings never contain register or coil payload values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding {
    /// The frame could not be parsed.
    Malformed(Error),
    /// A request field violates the specification.
    InvalidRequest {
        /// Unit / server address.
        unit: u8,
        /// Raw function code.
        function: u8,
        /// The problem.
        issue: FieldIssue,
    },
    /// A response field violates the specification or disagrees with its request.
    InvalidResponse {
        /// Unit / server address.
        unit: u8,
        /// Raw function code (exception bit included).
        function: u8,
        /// The problem.
        issue: FieldIssue,
    },
    /// A request uses a function code that the policy does not permit.
    FunctionNotPermitted {
        /// Unit / server address.
        unit: u8,
        /// Raw function code.
        function: u8,
        /// Category of the function (write, diagnostic, unknown, ...).
        category: FunctionCategory,
    },
    /// A write-category request addressed to unit / address 0 (serial broadcast; on TCP a
    /// gateway may forward it as a broadcast). Broadcasts get no response, so their effect
    /// cannot be confirmed.
    BroadcastWrite {
        /// Raw function code.
        function: u8,
    },
    /// A diagnostics (FC 8) request with a sub-function that changes device state or
    /// configuration (restart communications, change ASCII input delimiter, force listen-only,
    /// clear counters, clear overrun). See [`crate::STATE_CHANGING_DIAGNOSTICS`].
    StateChangingDiagnostic {
        /// Unit / server address.
        unit: u8,
        /// Sub-function code.
        sub_function: u16,
    },
    /// An exception response was observed.
    ExceptionResponse {
        /// Unit / server address.
        unit: u8,
        /// Function code with the exception bit cleared.
        function: u8,
        /// Exception code.
        code: ExceptionCode,
    },
    /// Exception responses from one unit reached the policy threshold within the window.
    ExceptionStorm {
        /// Unit / server address.
        unit: u8,
        /// Exceptions counted in the current window.
        count: u16,
    },
    /// A response with no matching pending request.
    UnmatchedResponse {
        /// Unit / server address.
        unit: u8,
        /// MBAP transaction identifier (`None` for RTU).
        transaction_id: Option<u16>,
    },
    /// A response whose function code differs from its request's.
    ResponseFunctionMismatch {
        /// Unit / server address.
        unit: u8,
        /// Function code of the request.
        expected: u8,
        /// Function code of the response (exception bit cleared).
        observed: u8,
    },
    /// A request reused a transaction identifier that is still pending for the same unit.
    DuplicateTransaction {
        /// Unit / server address.
        unit: u8,
        /// MBAP transaction identifier.
        transaction_id: u16,
    },
    /// The pairing table was full; the oldest pending request was evicted.
    PairingTableFull {
        /// Capacity of the table.
        capacity: u16,
    },
    /// Pending requests expired without a response.
    RequestsTimedOut {
        /// Number of requests expired before this frame (saturating).
        count: u16,
    },
    /// RTU address in the reserved range 248..=255.
    ReservedAddress {
        /// The address.
        address: u8,
    },
}

impl Finding {
    /// Stable identifier for this finding kind.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "MODBUS-MALFORMED",
            Self::InvalidRequest { .. } => "MODBUS-INVALID-REQUEST",
            Self::InvalidResponse { .. } => "MODBUS-INVALID-RESPONSE",
            Self::FunctionNotPermitted { .. } => "MODBUS-FUNCTION-NOT-PERMITTED",
            Self::BroadcastWrite { .. } => "MODBUS-BROADCAST-WRITE",
            Self::StateChangingDiagnostic { .. } => "MODBUS-STATE-CHANGING-DIAGNOSTIC",
            Self::ExceptionResponse { .. } => "MODBUS-EXCEPTION",
            Self::ExceptionStorm { .. } => "MODBUS-EXCEPTION-STORM",
            Self::UnmatchedResponse { .. } => "MODBUS-UNMATCHED-RESPONSE",
            Self::ResponseFunctionMismatch { .. } => "MODBUS-RESPONSE-FUNCTION-MISMATCH",
            Self::DuplicateTransaction { .. } => "MODBUS-DUPLICATE-TRANSACTION",
            Self::PairingTableFull { .. } => "MODBUS-PAIRING-TABLE-FULL",
            Self::RequestsTimedOut { .. } => "MODBUS-REQUESTS-TIMED-OUT",
            Self::ReservedAddress { .. } => "MODBUS-RESERVED-ADDRESS",
        }
    }

    /// Advisory severity.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::FunctionNotPermitted { category, .. } => match category {
                FunctionCategory::Write => Severity::High,
                FunctionCategory::Diagnostic
                | FunctionCategory::Encapsulated
                | FunctionCategory::UserDefined
                | FunctionCategory::Unknown => Severity::Medium,
                FunctionCategory::Read | FunctionCategory::Identification => Severity::Low,
            },
            Self::BroadcastWrite { .. } | Self::StateChangingDiagnostic { .. } => Severity::High,
            Self::Malformed(_)
            | Self::InvalidRequest { .. }
            | Self::ExceptionStorm { .. }
            | Self::DuplicateTransaction { .. } => Severity::Medium,
            Self::InvalidResponse { .. }
            | Self::UnmatchedResponse { .. }
            | Self::ResponseFunctionMismatch { .. }
            | Self::PairingTableFull { .. }
            | Self::ReservedAddress { .. } => Severity::Low,
            Self::ExceptionResponse { .. } | Self::RequestsTimedOut { .. } => Severity::Info,
        }
    }

    /// Evidence class.
    #[must_use]
    pub const fn class(&self) -> FindingClass {
        match self {
            Self::Malformed(_)
            | Self::InvalidRequest { .. }
            | Self::InvalidResponse { .. }
            | Self::ReservedAddress { .. } => FindingClass::Malformed,
            Self::FunctionNotPermitted { .. }
            | Self::BroadcastWrite { .. }
            | Self::StateChangingDiagnostic { .. } => FindingClass::PolicyViolation,
            Self::ExceptionResponse { .. }
            | Self::ExceptionStorm { .. }
            | Self::UnmatchedResponse { .. }
            | Self::ResponseFunctionMismatch { .. }
            | Self::DuplicateTransaction { .. }
            | Self::PairingTableFull { .. }
            | Self::RequestsTimedOut { .. } => FindingClass::Advisory,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())?;
        match self {
            Self::Malformed(e) => write!(f, ": {e}"),
            Self::InvalidRequest { unit, function, issue }
            | Self::InvalidResponse { unit, function, issue } => {
                write!(f, ": unit {unit} function {function}: {issue}")
            }
            Self::FunctionNotPermitted { unit, function, category } => {
                write!(f, ": unit {unit} function {function} ({category:?})")
            }
            Self::BroadcastWrite { function } => write!(f, ": function {function}"),
            Self::StateChangingDiagnostic { unit, sub_function } => {
                write!(f, ": unit {unit} sub-function {sub_function:#06x}")
            }
            Self::ExceptionResponse { unit, function, code } => {
                write!(f, ": unit {unit} function {function} code {}", code.code())
            }
            Self::ExceptionStorm { unit, count } => write!(f, ": unit {unit} count {count}"),
            Self::UnmatchedResponse { unit, transaction_id } => match transaction_id {
                Some(t) => write!(f, ": unit {unit} transaction {t}"),
                None => write!(f, ": unit {unit}"),
            },
            Self::ResponseFunctionMismatch { unit, expected, observed } => {
                write!(f, ": unit {unit} expected {expected} observed {observed}")
            }
            Self::DuplicateTransaction { unit, transaction_id } => {
                write!(f, ": unit {unit} transaction {transaction_id}")
            }
            Self::PairingTableFull { capacity } => write!(f, ": capacity {capacity}"),
            Self::RequestsTimedOut { count } => write!(f, ": {count} requests"),
            Self::ReservedAddress { address } => write!(f, ": address {address}"),
        }
    }
}

/// Maximum findings recorded for one observed frame.
pub const MAX_FINDINGS: usize = 8;

/// Findings for one observed frame (fixed capacity [`MAX_FINDINGS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Findings {
    items: [Option<Finding>; MAX_FINDINGS],
    len: usize,
    dropped: u8,
}

impl Findings {
    /// An empty container.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; MAX_FINDINGS],
            len: 0,
            dropped: 0,
        }
    }

    /// Append a finding; returns `false` (and counts a drop) when full.
    pub(crate) fn push(&mut self, finding: Finding) -> bool {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len += 1;
                true
            }
            None => {
                self.dropped = self.dropped.saturating_add(1);
                false
            }
        }
    }

    /// Number of recorded findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing was recorded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u8 {
        self.dropped
    }

    /// Iterate recorded findings in order of detection.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().filter_map(Option::as_ref)
    }

    /// `true` if any recorded finding has the given stable code.
    #[must_use]
    pub fn contains_code(&self, code: &str) -> bool {
        self.iter().any(|f| f.code() == code)
    }

    /// Highest severity among recorded findings.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }
}

impl Default for Findings {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn capacity_and_drops() {
        let mut f = Findings::new();
        for i in 0..MAX_FINDINGS {
            assert!(f.push(Finding::ReservedAddress { address: 248 + i as u8 }));
        }
        assert!(!f.push(Finding::ReservedAddress { address: 255 }));
        assert_eq!(f.len(), MAX_FINDINGS);
        assert_eq!(f.dropped(), 1);
        assert_eq!(f.iter().count(), MAX_FINDINGS);
    }

    #[test]
    fn severity_of_not_permitted_depends_on_category() {
        let w = Finding::FunctionNotPermitted {
            unit: 1,
            function: 6,
            category: FunctionCategory::Write,
        };
        let r = Finding::FunctionNotPermitted {
            unit: 1,
            function: 20,
            category: FunctionCategory::Read,
        };
        assert_eq!(w.severity(), Severity::High);
        assert_eq!(r.severity(), Severity::Low);
        assert_eq!(w.class(), FindingClass::PolicyViolation);
    }

    #[test]
    fn display_starts_with_code() {
        let f = Finding::ExceptionStorm { unit: 3, count: 10 };
        let s = f.to_string();
        assert!(s.starts_with("MODBUS-EXCEPTION-STORM"), "{s}");
        let f = Finding::Malformed(Error::Truncated);
        assert_eq!(f.to_string(), "MODBUS-MALFORMED: input truncated");
    }

    #[test]
    fn max_severity_and_contains() {
        let mut f = Findings::new();
        assert_eq!(f.max_severity(), None);
        f.push(Finding::RequestsTimedOut { count: 1 });
        f.push(Finding::BroadcastWrite { function: 6 });
        assert_eq!(f.max_severity(), Some(Severity::High));
        assert!(f.contains_code("MODBUS-BROADCAST-WRITE"));
        assert!(!f.contains_code("MODBUS-EXCEPTION"));
    }
}
