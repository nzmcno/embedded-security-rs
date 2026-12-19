//! Caller-supplied observation policy.

use core::fmt;

/// Direction of an observed frame. A passive observer cannot always infer it from the bytes,
/// so the caller supplies it (for TCP: towards port 502 is a request, from it a response; for
/// RTU: master transmissions are requests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Client/master to server/slave.
    Request,
    /// Server/slave to client/master.
    Response,
}

/// Set of permitted function codes (1..=127) stored as a 128-bit mask.
///
/// Code 0 and codes with the exception bit set are never members.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FunctionSet(u128);

impl FunctionSet {
    /// The empty set.
    pub const EMPTY: Self = Self(0);

    /// Read-only default: FC 1, 2, 3, 4 (read coils, discrete inputs, holding and input
    /// registers).
    #[must_use]
    pub const fn reads() -> Self {
        Self::EMPTY.with(1).with(2).with(3).with(4)
    }

    /// Add `code`. Codes 0 and >= 128 are ignored.
    #[must_use]
    pub const fn with(self, code: u8) -> Self {
        if code == 0 || code >= 128 {
            self
        } else {
            Self(self.0 | (1u128 << code))
        }
    }

    /// Remove `code`.
    #[must_use]
    pub const fn without(self, code: u8) -> Self {
        if code == 0 || code >= 128 {
            self
        } else {
            Self(self.0 & !(1u128 << code))
        }
    }

    /// `true` if `code` is a member.
    #[must_use]
    pub const fn contains(self, code: u8) -> bool {
        code != 0 && code < 128 && (self.0 >> code) & 1 == 1
    }

    /// Iterate member codes in ascending order.
    pub fn iter(self) -> impl Iterator<Item = u8> {
        (1u8..128).filter(move |&c| self.contains(c))
    }
}

impl fmt::Debug for FunctionSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

/// Observation policy. Construct with [`ObservationPolicy::read_only`] (also the `Default`) and
/// adjust public fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ObservationPolicy {
    /// Function codes that may appear in requests without a `FunctionNotPermitted` finding.
    pub permitted: FunctionSet,
    /// Exception responses from one unit within `exception_window_us` that trigger an
    /// `ExceptionStorm` finding (reported once per window when the count reaches this value).
    /// 0 disables storm detection.
    pub exception_storm_threshold: u16,
    /// Exception counting window in microseconds.
    pub exception_window_us: u64,
    /// Pending requests older than this are expired and reported as timed out.
    /// 0 disables expiry.
    pub response_timeout_us: u64,
}

impl ObservationPolicy {
    /// Read-only policy: FC 1-4 permitted, storm at 10 exceptions per second per unit,
    /// 1-second response timeout. The thresholds are defaults chosen for this crate, not
    /// values from the Modbus specification; tune them per site.
    #[must_use]
    pub const fn read_only() -> Self {
        Self {
            permitted: FunctionSet::reads(),
            exception_storm_threshold: 10,
            exception_window_us: 1_000_000,
            response_timeout_us: 1_000_000,
        }
    }
}

impl Default for ObservationPolicy {
    fn default() -> Self {
        Self::read_only()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn reads_contains_only_1_to_4() {
        let s = FunctionSet::reads();
        for c in 0u8..=255 {
            assert_eq!(s.contains(c), (1..=4).contains(&c), "code {c}");
        }
    }

    #[test]
    fn with_and_without() {
        let s = FunctionSet::EMPTY.with(127).with(6);
        assert!(s.contains(127));
        assert!(s.contains(6));
        assert!(!s.without(6).contains(6));
        // Out-of-range codes are ignored.
        assert_eq!(FunctionSet::EMPTY.with(0), FunctionSet::EMPTY);
        assert_eq!(FunctionSet::EMPTY.with(128), FunctionSet::EMPTY);
        assert_eq!(FunctionSet::EMPTY.with(255), FunctionSet::EMPTY);
        assert!(!FunctionSet::EMPTY.with(0x83).contains(0x83));
    }

    #[test]
    fn iter_and_debug() {
        let s = FunctionSet::reads();
        let mut it = s.iter();
        assert_eq!(it.next(), Some(1));
        assert_eq!(s.iter().count(), 4);
        assert_eq!(format!("{s:?}"), "{1, 2, 3, 4}");
    }

    #[test]
    fn default_is_read_only() {
        assert_eq!(ObservationPolicy::default(), ObservationPolicy::read_only());
    }
}
