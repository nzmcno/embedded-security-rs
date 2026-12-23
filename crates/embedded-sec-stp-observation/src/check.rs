//! Stateless checks of tree parameters.

use crate::bpdu::TreeParameters;
use crate::id::{BridgeId, Timer};

/// What is wrong with the timers of a BPDU.
///
/// Ranges: RFC 4188 (max age 6 to 40 s, hello time 1 to 10 s, forward delay 4
/// to 30 s). 802.1D-2004 fixes the hello time at 2 s, but switches still offer
/// the older range, so other values from 1 to 10 s are not reported.
/// Relations: 802.1D-2004 clause 17.14.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TimerIssues {
    /// Max age outside 6 to 40 s.
    pub max_age_range: bool,
    /// Hello time outside 1 to 10 s.
    pub hello_time_range: bool,
    /// Forward delay outside 4 to 30 s.
    pub forward_delay_range: bool,
    /// Max age exceeds 2 x (forward delay - 1 s).
    pub max_age_too_long: bool,
    /// Max age is below 2 x (hello time + 1 s).
    pub max_age_too_short: bool,
}

impl TimerIssues {
    /// Checks the three timers that the root bridge announces.
    #[must_use]
    pub fn check(parameters: &TreeParameters) -> Self {
        let outside = |t: Timer, low: u8, high: u8| {
            t < Timer::from_secs(low) || t > Timer::from_secs(high)
        };
        let units = |t: Timer| i32::from(t.0);
        let max_age = units(parameters.max_age);
        Self {
            max_age_range: outside(parameters.max_age, 6, 40),
            hello_time_range: outside(parameters.hello_time, 1, 10),
            forward_delay_range: outside(parameters.forward_delay, 4, 30),
            max_age_too_long: max_age > 2 * (units(parameters.forward_delay) - 256),
            max_age_too_short: max_age < 2 * (units(parameters.hello_time) + 256),
        }
    }

    /// `true` if at least one check failed.
    #[must_use]
    pub const fn any(&self) -> bool {
        self.max_age_range
            || self.hello_time_range
            || self.forward_delay_range
            || self.max_age_too_long
            || self.max_age_too_short
    }
}

/// Contradiction between root, sender and cost that no correct bridge sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VectorIssue {
    /// A root or bridge address is zero or a group address.
    InvalidAddress,
    /// The sender has a better identifier than the root it names. It would
    /// be the root itself.
    SenderBetterThanRoot,
    /// Cost 0, but the sender (or regional root) is not the root.
    ZeroCostFromNonRoot,
    /// The root itself announces a cost other than 0.
    RootWithCost,
}

impl VectorIssue {
    /// Returns the first contradiction, in declaration order. `sender` is the
    /// sending bridge, which differs from `parameters.designated` in MSTP.
    #[must_use]
    pub fn check(parameters: &TreeParameters, sender: BridgeId) -> Option<Self> {
        let p = parameters;
        let addresses = [p.root.mac, p.designated.mac, sender.mac];
        if addresses.iter().any(|a| !a.is_valid_unicast()) {
            Some(Self::InvalidAddress)
        } else if p.designated < p.root || sender < p.root {
            Some(Self::SenderBetterThanRoot)
        } else if p.root_path_cost == 0 && p.designated != p.root {
            Some(Self::ZeroCostFromNonRoot)
        } else if p.root_path_cost != 0 && p.designated == p.root {
            Some(Self::RootWithCost)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpdu::Flags;
    use crate::id::PortId;
    use crate::mac::MacAddr;

    const ROOT: BridgeId = BridgeId::new(0x1000, MacAddr([2, 0, 0, 0, 0, 1]));
    const OTHER: BridgeId = BridgeId::new(0x8000, MacAddr([2, 0, 0, 0, 0, 2]));

    fn parameters(max_age: u8, hello: u8, forward_delay: u8) -> TreeParameters {
        TreeParameters {
            flags: Flags(0),
            root: ROOT,
            root_path_cost: 4,
            designated: OTHER,
            port: PortId(0x8001),
            message_age: Timer(0),
            max_age: Timer::from_secs(max_age),
            hello_time: Timer::from_secs(hello),
            forward_delay: Timer::from_secs(forward_delay),
        }
    }

    #[test]
    fn default_and_extreme_timers_are_fine() {
        // (6, 1, 4): 2 * 3 = 6 >= 6 >= 4. (40, 10, 30): 58 >= 40 >= 22.
        // (28, 2, 15): 28 >= 28, the upper limit for the default delay.
        for (max_age, hello, delay) in [(20, 2, 15), (6, 1, 4), (40, 10, 30), (28, 2, 15)] {
            let issues = TimerIssues::check(&parameters(max_age, hello, delay));
            assert!(!issues.any(), "{max_age} {hello} {delay}: {issues:?}");
        }
    }

    #[test]
    fn timer_ranges_and_relations() {
        let i = TimerIssues::check(&parameters(41, 11, 31));
        assert!(i.max_age_range && i.hello_time_range && i.forward_delay_range);
        assert!(!i.max_age_too_long && !i.max_age_too_short); // 60 >= 41 >= 24
        let i = TimerIssues::check(&parameters(29, 2, 15)); // 28 < 29
        assert!(i.max_age_too_long && !i.max_age_range);
        let i = TimerIssues::check(&parameters(7, 3, 15)); // 7 < 8
        assert!(i.max_age_too_short && !i.max_age_too_long);
        let i = TimerIssues::check(&parameters(0, 0, 0)); // 0 > -2, 0 < 2
        assert!(i.max_age_range && i.hello_time_range && i.forward_delay_range);
        assert!(i.max_age_too_long && i.max_age_too_short);
        let mut p = parameters(20, 1, 15);
        p.hello_time = Timer(0x00FF);
        assert!(TimerIssues::check(&p).hello_time_range);
    }

    #[test]
    fn vector_issues() {
        let good = parameters(20, 2, 15);
        assert_eq!(VectorIssue::check(&good, OTHER), None);
        let root = TreeParameters {
            root_path_cost: 0,
            designated: ROOT,
            ..good
        };
        assert_eq!(VectorIssue::check(&root, ROOT), None);
        // MSTP: another bridge in the root's region, external cost 0.
        assert_eq!(VectorIssue::check(&root, OTHER), None);

        let zero = TreeParameters {
            root_path_cost: 0,
            ..good
        };
        assert_eq!(
            VectorIssue::check(&zero, OTHER),
            Some(VectorIssue::ZeroCostFromNonRoot)
        );
        let paid = TreeParameters {
            designated: ROOT,
            ..good
        };
        assert_eq!(
            VectorIssue::check(&paid, ROOT),
            Some(VectorIssue::RootWithCost)
        );
        let better = BridgeId::new(0, MacAddr([2, 0, 0, 0, 0, 3]));
        assert_eq!(
            VectorIssue::check(&good, better),
            Some(VectorIssue::SenderBetterThanRoot)
        );
        let group = BridgeId::new(0x8000, MacAddr([3, 0, 0, 0, 0, 3]));
        assert_eq!(
            VectorIssue::check(&good, group),
            Some(VectorIssue::InvalidAddress)
        );
    }
}
