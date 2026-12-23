//! What the caller knows beyond the texts.

use crate::finding::Severity;

/// The program that reads the texts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Program {
    /// chronyd with `chrony.conf`.
    Chrony,
    /// ntpd of ntp.org with `ntp.conf`.
    Ntpd,
    /// ntpd of NTPsec with `ntp.conf`.
    Ntpsec,
    /// `systemd-timesyncd` with `timesyncd.conf`.
    Timesyncd,
    /// ntpd of BusyBox. The first text holds its arguments, one per line and
    /// without the name of the program. Further texts are its `/etc/ntp.conf`.
    BusyboxNtpd,
}

/// A release of the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    major: u16,
    minor: u16,
    patch: u16,
}

impl Version {
    /// For example `Version::new(4, 6, 1)` for chrony 4.6.1, `Version::new(4, 2, 8)`
    /// for ntpd 4.2.8p18 and `Version::new(257, 0, 0)` for systemd 257.
    #[must_use]
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

/// What the device has for a clock while it is switched off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Clock {
    /// A clock with a battery that Linux reads at the start.
    BatteryBacked,
    /// None. After each start, the time is wrong, perhaps by years.
    NoBattery,
}

/// Facts that the texts do not contain. Everything that is left out is judged like
/// the worse case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    program: Program,
    version: Option<Version>,
    clock: Option<Clock>,
    large_first_step: Option<bool>,
    firewall: bool,
    all_files: bool,
}

impl Policy {
    /// Names the program that reads the texts.
    #[must_use]
    pub const fn new(program: Program) -> Self {
        Self {
            program,
            version: None,
            clock: None,
            large_first_step: None,
            firewall: false,
            all_files: false,
        }
    }

    /// Sets the version of the program. Without it, the oldest known one is assumed
    /// where defaults changed. It has no effect for BusyBox.
    #[must_use]
    pub const fn with_version(mut self, version: Version) -> Self {
        self.version = Some(version);
        self
    }

    /// States whether the device keeps the time while it is off.
    #[must_use]
    pub const fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = Some(clock);
        self
    }

    /// States whether ntpd is started with `-g`, so that the first correction may be
    /// larger than 1000 seconds. Only for [`Program::Ntpd`] and [`Program::Ntpsec`].
    #[must_use]
    pub const fn with_large_first_step(mut self, is_allowed: bool) -> Self {
        self.large_first_step = Some(is_allowed);
        self
    }

    /// States that a firewall refuses requests from other machines to UDP ports 123
    /// and 323, for IPv4 and IPv6. Findings about open services are Low then.
    #[must_use]
    pub const fn with_firewall(mut self) -> Self {
        self.firewall = true;
        self
    }

    /// States that the audited texts include all files that the program reads.
    /// Settings that read further files are Info then.
    #[must_use]
    pub const fn with_all_files(mut self) -> Self {
        self.all_files = true;
        self
    }

    pub(crate) const fn program(&self) -> Program {
        self.program
    }

    pub(crate) const fn version(&self) -> Option<Version> {
        self.version
    }

    pub(crate) const fn large_first_step(&self) -> Option<bool> {
        self.large_first_step
    }

    /// Whether the version is known and not older than this one.
    pub(crate) fn is_at_least(&self, version: Version) -> bool {
        self.version.is_some_and(|known| known >= version)
    }

    /// Severity of an open service: Low behind a firewall.
    pub(crate) fn exposed(&self, severity: Severity) -> Severity {
        if self.firewall {
            severity.min(Severity::Low)
        } else {
            severity
        }
    }

    /// Severity of something that keeps a clock wrong which was wrong at the start.
    /// `None` with a battery.
    pub(crate) const fn after_start(&self) -> Option<Severity> {
        match self.clock {
            Some(Clock::BatteryBacked) => None,
            Some(Clock::NoBattery) => Some(Severity::Medium),
            None => Some(Severity::Low),
        }
    }

    /// Severity of a setting that reads a further file.
    pub(crate) const fn further_file(&self) -> Severity {
        if self.all_files {
            Severity::Info
        } else {
            Severity::High
        }
    }

    pub(crate) const fn has_all_files(&self) -> bool {
        self.all_files
    }

    /// Oldest and newest version whose documentation was compared.
    pub(crate) const fn known_versions(&self) -> Option<(Version, Version)> {
        match self.program {
            Program::Chrony => Some((Version::new(3, 5, 0), Version::new(4, 9, u16::MAX))),
            Program::Ntpd => Some((Version::new(4, 2, 8), Version::new(4, 2, 8))),
            Program::Ntpsec => Some((Version::new(1, 1, 3), Version::new(1, 2, 5))),
            Program::Timesyncd => Some((
                Version::new(236, 0, 0),
                Version::new(263, u16::MAX, u16::MAX),
            )),
            Program::BusyboxNtpd => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        let policy = Policy::new(Program::Chrony);
        assert!(!policy.is_at_least(Version::new(3, 5, 0)));
        let policy = policy.with_version(Version::new(4, 6, 1));
        assert!(policy.is_at_least(Version::new(4, 6, 1)));
        assert!(policy.is_at_least(Version::new(4, 0, 9)));
        assert!(!policy.is_at_least(Version::new(4, 7, 0)));
        for program in [Program::Chrony, Program::Ntpd, Program::Ntpsec, Program::Timesyncd] {
            let (oldest, newest) = Policy::new(program).known_versions().expect("listed");
            assert!(oldest <= newest);
        }
    }

    #[test]
    fn severities() {
        let policy = Policy::new(Program::Ntpd);
        assert_eq!(policy.exposed(Severity::High), Severity::High);
        assert_eq!(policy.with_firewall().exposed(Severity::High), Severity::Low);
        assert_eq!(policy.with_firewall().exposed(Severity::Info), Severity::Info);
        assert_eq!(policy.after_start(), Some(Severity::Low));
        assert_eq!(policy.with_clock(Clock::BatteryBacked).after_start(), None);
        assert_eq!(
            policy.with_clock(Clock::NoBattery).after_start(),
            Some(Severity::Medium)
        );
        assert_eq!(policy.further_file(), Severity::High);
        assert_eq!(policy.with_all_files().further_file(), Severity::Info);
    }
}
