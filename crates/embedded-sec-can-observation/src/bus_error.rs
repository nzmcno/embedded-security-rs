//! Caller-supplied error frames and controller fault-confinement state.

/// Kind of a reported bus error (mirrors the ISO 11898-1 error types plus overrun).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BusErrorKind {
    /// Bit error: monitored bit differs from the sent one.
    Bit,
    /// Stuff error: six consecutive equal bits.
    Stuff,
    /// CRC error.
    Crc,
    /// Form error: fixed-form field has an illegal value.
    Form,
    /// Acknowledgement error.
    Acknowledge,
    /// Receive buffer overrun (controller-level, not a bus error).
    Overrun,
    /// Anything else.
    Other,
}

/// Fault-confinement state of the observing controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum ErrorState {
    /// Error active (TEC and REC ≤ 127).
    #[default]
    Active,
    /// Error warning, a controller-specific level (commonly a counter ≥ 96). Only produced when
    /// the caller reports it.
    Warning,
    /// Error passive (TEC or REC > 127).
    Passive,
    /// Bus-off (TEC > 255).
    BusOff,
}

impl ErrorState {
    /// Derive the state from error counters using the ISO 11898-1 thresholds. Never returns
    /// [`ErrorState::Warning`], which depends on the controller.
    #[must_use]
    pub const fn from_counters(tec: u16, rec: u16) -> Self {
        if tec > 255 {
            Self::BusOff
        } else if tec > 127 || rec > 127 {
            Self::Passive
        } else {
            Self::Active
        }
    }
}

/// Controller status snapshot supplied by the caller (for example read from a TWAI driver).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ControllerStatus {
    /// Reported state.
    pub state: ErrorState,
    /// Transmit error counter.
    pub tec: u16,
    /// Receive error counter.
    pub rec: u16,
}

impl ControllerStatus {
    /// Build a status whose state is derived from the counters.
    #[must_use]
    pub const fn from_counters(tec: u16, rec: u16) -> Self {
        Self {
            state: ErrorState::from_counters(tec, rec),
            tec,
            rec,
        }
    }
}

/// Cumulative error counters (saturating).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ErrorCounters {
    /// Bit errors.
    pub bit: u32,
    /// Stuff errors.
    pub stuff: u32,
    /// CRC errors.
    pub crc: u32,
    /// Form errors.
    pub form: u32,
    /// Acknowledgement errors.
    pub acknowledge: u32,
    /// Overruns.
    pub overrun: u32,
    /// Other errors.
    pub other: u32,
    /// Transitions into the warning state.
    pub warning_entries: u32,
    /// Transitions into error passive.
    pub passive_entries: u32,
    /// Transitions into bus-off.
    pub bus_off_entries: u32,
}

impl ErrorCounters {
    pub(crate) const fn new() -> Self {
        Self {
            bit: 0,
            stuff: 0,
            crc: 0,
            form: 0,
            acknowledge: 0,
            overrun: 0,
            other: 0,
            warning_entries: 0,
            passive_entries: 0,
            bus_off_entries: 0,
        }
    }

    pub(crate) fn record(&mut self, kind: BusErrorKind) {
        let slot = match kind {
            BusErrorKind::Bit => &mut self.bit,
            BusErrorKind::Stuff => &mut self.stuff,
            BusErrorKind::Crc => &mut self.crc,
            BusErrorKind::Form => &mut self.form,
            BusErrorKind::Acknowledge => &mut self.acknowledge,
            BusErrorKind::Overrun => &mut self.overrun,
            BusErrorKind::Other => &mut self.other,
        };
        *slot = slot.saturating_add(1);
    }

    /// Sum of all error-frame counters (saturating).
    #[must_use]
    pub fn total_errors(&self) -> u32 {
        [
            self.bit,
            self.stuff,
            self.crc,
            self.form,
            self.acknowledge,
            self.overrun,
            self.other,
        ]
        .iter()
        .fold(0u32, |acc, &n| acc.saturating_add(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_thresholds() {
        assert_eq!(ErrorState::from_counters(0, 0), ErrorState::Active);
        assert_eq!(ErrorState::from_counters(127, 127), ErrorState::Active);
        assert_eq!(ErrorState::from_counters(128, 0), ErrorState::Passive);
        assert_eq!(ErrorState::from_counters(0, 128), ErrorState::Passive);
        assert_eq!(ErrorState::from_counters(255, 0), ErrorState::Passive);
        assert_eq!(ErrorState::from_counters(256, 0), ErrorState::BusOff);
    }

    #[test]
    fn counters_saturate() {
        let mut c = ErrorCounters::new();
        c.bit = u32::MAX;
        c.record(BusErrorKind::Bit);
        assert_eq!(c.bit, u32::MAX);
        c.record(BusErrorKind::Crc);
        assert_eq!(c.total_errors(), u32::MAX);
    }
}
