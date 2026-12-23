//! Settings that restrict what a service can do.

use core::fmt;

use crate::syntax::parse_bool;

/// A setting that restricts the processes of a unit.
///
/// The meaning of each one is described in systemd.exec(5), for `DevicePolicy` in
/// systemd.resource-control(5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Protection {
    /// `User`: on if it names another user than root.
    User,
    /// `DynamicUser`: a user that exists only while the service runs. It switches
    /// several others on.
    DynamicUser,
    /// `NoNewPrivileges`
    NoNewPrivileges,
    /// `CapabilityBoundingSet`
    CapabilityBoundingSet,
    /// `SystemCallFilter`
    SystemCallFilter,
    /// `SystemCallArchitectures`
    SystemCallArchitectures,
    /// `RestrictAddressFamilies`
    RestrictAddressFamilies,
    /// `RestrictNamespaces`
    RestrictNamespaces,
    /// `RestrictRealtime`
    RestrictRealtime,
    /// `RestrictSUIDSGID`
    RestrictSuidSgid,
    /// `MemoryDenyWriteExecute`
    MemoryDenyWriteExecute,
    /// `LockPersonality`
    LockPersonality,
    /// `ProtectSystem`
    ProtectSystem,
    /// `ProtectHome`
    ProtectHome,
    /// `ProtectProc`. By the manual it has no effect on root.
    ProtectProc,
    /// `ProcSubset`
    ProcSubset,
    /// `ProtectHostname`
    ProtectHostname,
    /// `ProtectClock`
    ProtectClock,
    /// `ProtectKernelTunables`
    ProtectKernelTunables,
    /// `ProtectKernelModules`
    ProtectKernelModules,
    /// `ProtectKernelLogs`
    ProtectKernelLogs,
    /// `ProtectControlGroups`
    ProtectControlGroups,
    /// `PrivateTmp`
    PrivateTmp,
    /// `PrivateDevices`
    PrivateDevices,
    /// `PrivateNetwork`
    PrivateNetwork,
    /// `PrivateUsers`
    PrivateUsers,
    /// `PrivateMounts`
    PrivateMounts,
    /// `PrivateIPC`
    PrivateIpc,
    /// `PrivatePIDs`
    PrivatePids,
    /// `DevicePolicy`
    DevicePolicy,
}

const COUNT: usize = 30;

impl Protection {
    /// All protections that this crate knows, in the order of their declaration.
    pub const ALL: [Self; COUNT] = [
        Self::User,
        Self::DynamicUser,
        Self::NoNewPrivileges,
        Self::CapabilityBoundingSet,
        Self::SystemCallFilter,
        Self::SystemCallArchitectures,
        Self::RestrictAddressFamilies,
        Self::RestrictNamespaces,
        Self::RestrictRealtime,
        Self::RestrictSuidSgid,
        Self::MemoryDenyWriteExecute,
        Self::LockPersonality,
        Self::ProtectSystem,
        Self::ProtectHome,
        Self::ProtectProc,
        Self::ProcSubset,
        Self::ProtectHostname,
        Self::ProtectClock,
        Self::ProtectKernelTunables,
        Self::ProtectKernelModules,
        Self::ProtectKernelLogs,
        Self::ProtectControlGroups,
        Self::PrivateTmp,
        Self::PrivateDevices,
        Self::PrivateNetwork,
        Self::PrivateUsers,
        Self::PrivateMounts,
        Self::PrivateIpc,
        Self::PrivatePids,
        Self::DevicePolicy,
    ];

    /// Name of the setting in a unit file.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::User => "User",
            Self::DynamicUser => "DynamicUser",
            Self::NoNewPrivileges => "NoNewPrivileges",
            Self::CapabilityBoundingSet => "CapabilityBoundingSet",
            Self::SystemCallFilter => "SystemCallFilter",
            Self::SystemCallArchitectures => "SystemCallArchitectures",
            Self::RestrictAddressFamilies => "RestrictAddressFamilies",
            Self::RestrictNamespaces => "RestrictNamespaces",
            Self::RestrictRealtime => "RestrictRealtime",
            Self::RestrictSuidSgid => "RestrictSUIDSGID",
            Self::MemoryDenyWriteExecute => "MemoryDenyWriteExecute",
            Self::LockPersonality => "LockPersonality",
            Self::ProtectSystem => "ProtectSystem",
            Self::ProtectHome => "ProtectHome",
            Self::ProtectProc => "ProtectProc",
            Self::ProcSubset => "ProcSubset",
            Self::ProtectHostname => "ProtectHostname",
            Self::ProtectClock => "ProtectClock",
            Self::ProtectKernelTunables => "ProtectKernelTunables",
            Self::ProtectKernelModules => "ProtectKernelModules",
            Self::ProtectKernelLogs => "ProtectKernelLogs",
            Self::ProtectControlGroups => "ProtectControlGroups",
            Self::PrivateTmp => "PrivateTmp",
            Self::PrivateDevices => "PrivateDevices",
            Self::PrivateNetwork => "PrivateNetwork",
            Self::PrivateUsers => "PrivateUsers",
            Self::PrivateMounts => "PrivateMounts",
            Self::PrivateIpc => "PrivateIPC",
            Self::PrivatePids => "PrivatePIDs",
            Self::DevicePolicy => "DevicePolicy",
        }
    }
}

impl fmt::Display for Protection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

/// What the files of a unit say about a protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtectionState {
    /// The files do not mention it. The default is no protection, unless
    /// `system.conf` says otherwise.
    NotSet,
    /// The files state the value without protection.
    Off,
    /// It was on and a later line switches it off.
    Cancelled,
    /// The last value restricts something. How much is not judged.
    On,
    /// Another setting of the unit switches it on.
    Implied,
    /// A value could not be read, settings contradict each other, or a part of the
    /// files was not evaluated or may not be applied.
    Unclear,
}

/// The state of every [`Protection`].
///
/// This is no rating. Commands with the prefix `+` run without most of them, a
/// kernel without the needed functions ignores some, and some have no effect on
/// certain processors: by the manual `RestrictNamespaces` works on x86, MIPS, 64-bit
/// PowerPC and s390 only, so not on ARM or RISC-V.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protections {
    states: [ProtectionState; COUNT],
}

impl Protections {
    pub(crate) const UNCLEAR: Self = Self {
        states: [ProtectionState::Unclear; COUNT],
    };
    pub(crate) const NOT_SET: Self = Self {
        states: [ProtectionState::NotSet; COUNT],
    };

    /// State of one protection.
    #[must_use]
    pub fn state(&self, protection: Protection) -> ProtectionState {
        self.states
            .get(protection as usize)
            .copied()
            .unwrap_or(ProtectionState::Unclear)
    }

    /// All protections with their states.
    pub fn iter(&self) -> impl Iterator<Item = (Protection, ProtectionState)> + '_ {
        Protection::ALL.into_iter().zip(self.states.iter().copied())
    }

    fn set(&mut self, protection: Protection, state: ProtectionState) {
        if let Some(slot) = self.states.get_mut(protection as usize) {
            *slot = state;
        }
    }
}

/// A line of a file.
#[derive(Clone, Copy)]
pub(crate) struct Place {
    pub(crate) file: usize,
    pub(crate) line: u32,
}

/// What a single value means.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Meaning {
    /// No protection. Earlier values are forgotten.
    Off,
    /// On, with a level to compare it with other values.
    On(u8),
    /// Only what the list names is allowed. Added to earlier lists.
    Allow,
    /// What the list names is not allowed.
    Deny,
    /// Nothing is allowed. Earlier values are forgotten.
    Nothing,
    Unclear,
}

/// Lines about one protection so far.
#[derive(Clone, Copy)]
struct Slot {
    state: ProtectionState,
    /// Highest level so far.
    best: u8,
    /// File in which the protection was first switched on.
    first_file: Option<usize>,
    /// The list names what is not allowed.
    denies: bool,
    widened: bool,
    place: Option<Place>,
}

impl Slot {
    const EMPTY: Self = Self {
        state: ProtectionState::NotSet,
        best: 0,
        first_file: None,
        denies: false,
        widened: false,
        place: None,
    };

    fn apply(&mut self, meaning: Meaning, place: Place) {
        let was_on = self.state == ProtectionState::On;
        let in_later_file = self.first_file.is_some_and(|file| file != place.file);
        self.place = Some(place);
        self.state = ProtectionState::On;
        match meaning {
            Meaning::Off => {
                self.state = if self.first_file.is_some() {
                    ProtectionState::Cancelled
                } else {
                    ProtectionState::Off
                };
                self.denies = false;
                self.widened = false;
            }
            Meaning::Unclear => self.state = ProtectionState::Unclear,
            Meaning::On(level) => {
                self.widened = level < self.best;
                self.best = self.best.max(level);
            }
            Meaning::Nothing => {
                self.denies = false;
                self.widened = false;
            }
            Meaning::Allow => {
                // Adds to what is allowed, or removes from what is not.
                self.widened |= in_later_file || (was_on && self.denies);
                self.denies &= was_on;
            }
            Meaning::Deny if was_on => {}
            Meaning::Deny => {
                self.denies = true;
                self.widened |= in_later_file;
            }
        }
        if self.state == ProtectionState::On {
            self.first_file = self.first_file.or(Some(place.file));
        }
    }
}

/// Collects the lines about protections.
pub(crate) struct Tracker {
    slots: [Slot; COUNT],
    /// A namespace of another process is used instead of a private one.
    pub(crate) other_network: bool,
    pub(crate) other_ipc: bool,
    pub(crate) other_users: bool,
}

/// What the lines about one protection amount to.
pub(crate) struct Summary {
    pub(crate) protection: Protection,
    pub(crate) state: ProtectionState,
    pub(crate) widened: bool,
    pub(crate) place: Option<Place>,
}

impl Tracker {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [Slot::EMPTY; COUNT],
            other_network: false,
            other_ipc: false,
            other_users: false,
        }
    }

    pub(crate) fn assign(&mut self, protection: Protection, value: &[u8], place: Place) {
        if let Some(slot) = self.slots.get_mut(protection as usize) {
            slot.apply(read(protection, value), place);
        }
    }

    /// The state of every protection, with the effects that settings have on each
    /// other.
    pub(crate) fn protections(&self) -> Protections {
        use Protection as P;
        use ProtectionState as S;

        let mut all = Protections::NOT_SET;
        for (protection, slot) in P::ALL.into_iter().zip(&self.slots) {
            all.set(protection, slot.state);
        }
        if all.state(P::DynamicUser) == S::On {
            // By the manual these cannot be switched off, or `disconnected` is
            // implied unless the value is true.
            for protection in [P::NoNewPrivileges, P::RestrictSuidSgid, P::PrivateTmp] {
                if all.state(protection) != S::On {
                    all.set(protection, S::Implied);
                }
            }
            // Implied too, but what an explicit `no` does is not described.
            for protection in [P::ProtectSystem, P::ProtectHome] {
                match all.state(protection) {
                    S::NotSet => all.set(protection, S::Implied),
                    S::Off | S::Cancelled => all.set(protection, S::Unclear),
                    _ => {}
                }
            }
            if all.state(P::User) == S::NotSet {
                all.set(P::User, S::Implied);
            }
        }
        if all.state(P::PrivateDevices) == S::On && all.state(P::DevicePolicy) == S::NotSet {
            all.set(P::DevicePolicy, S::Implied);
        }
        for (other, protection) in [
            (self.other_network, P::PrivateNetwork),
            (self.other_ipc, P::PrivateIpc),
            (self.other_users, P::PrivateUsers),
        ] {
            if other && all.state(protection) == S::On {
                all.set(protection, S::Unclear);
            }
        }
        all
    }

    /// The same with the place of the last line about each protection.
    pub(crate) fn summaries<'a>(
        &'a self,
        protections: &'a Protections,
    ) -> impl Iterator<Item = Summary> + 'a {
        protections
            .iter()
            .zip(&self.slots)
            .map(|((protection, state), slot)| Summary {
                protection,
                state,
                widened: slot.widened,
                place: slot.place,
            })
    }
}

/// Reads one value.
fn read(protection: Protection, value: &[u8]) -> Meaning {
    use Protection as P;
    match protection {
        P::User => user(value),
        P::CapabilityBoundingSet => match value {
            b"" => Meaning::Nothing,
            b"~" => Meaning::Off,
            _ => list(value),
        },
        P::SystemCallFilter => list(value),
        P::SystemCallArchitectures => match list(value) {
            Meaning::Deny => Meaning::Unclear,
            meaning => meaning,
        },
        P::RestrictAddressFamilies => match value {
            b"none" => Meaning::Nothing,
            _ => list(value),
        },
        P::RestrictNamespaces => match parse_bool(value) {
            Some(true) => Meaning::Nothing,
            Some(false) => Meaning::Off,
            None => list(value),
        },
        P::ProtectSystem => boolean(value, 1, &[(b"full", 2), (b"strict", 3)]),
        P::ProtectHome => boolean(value, 2, &[(b"tmpfs", 2), (b"read-only", 1)]),
        P::PrivateTmp => boolean(value, 1, &[(b"disconnected", 1)]),
        P::PrivateUsers => boolean(
            value,
            1,
            &[
                (b"self", 1),
                (b"identity", 1),
                (b"full", 1),
                (b"managed", 1),
            ],
        ),
        P::ProtectControlGroups => boolean(value, 1, &[(b"private", 1), (b"strict", 1)]),
        P::ProtectHostname => {
            // A host name can follow behind a colon.
            let mode = value.split(|&byte| byte == b':').next().unwrap_or_default();
            boolean(mode, 1, &[(b"private", 1)])
        }
        P::ProtectProc => word(
            value,
            &[
                (b"default", 0),
                (b"noaccess", 1),
                (b"invisible", 1),
                (b"ptraceable", 1),
            ],
        ),
        P::ProcSubset => word(value, &[(b"all", 0), (b"pid", 1)]),
        P::DevicePolicy => word(value, &[(b"auto", 0), (b"closed", 1), (b"strict", 2)]),
        P::DynamicUser
        | P::NoNewPrivileges
        | P::RestrictRealtime
        | P::RestrictSuidSgid
        | P::MemoryDenyWriteExecute
        | P::LockPersonality
        | P::ProtectClock
        | P::ProtectKernelTunables
        | P::ProtectKernelModules
        | P::ProtectKernelLogs
        | P::PrivateDevices
        | P::PrivateNetwork
        | P::PrivateMounts
        | P::PrivateIpc
        | P::PrivatePids => boolean(value, 1, &[]),
    }
}

/// Reads yes, no or one of the words. `yes` is the level of yes.
fn boolean(value: &[u8], yes: u8, words: &[(&[u8], u8)]) -> Meaning {
    match parse_bool(value) {
        Some(true) => Meaning::On(yes),
        Some(false) => Meaning::Off,
        None => word(value, words),
    }
}

/// Reads one of the words. Level 0 is no protection.
fn word(value: &[u8], words: &[(&[u8], u8)]) -> Meaning {
    match words.iter().find(|(name, _)| *name == value) {
        Some((_, 0)) => Meaning::Off,
        Some((_, level)) => Meaning::On(*level),
        None => Meaning::Unclear,
    }
}

fn list(value: &[u8]) -> Meaning {
    match value {
        b"" => Meaning::Off,
        // What this does is described only for `CapabilityBoundingSet`.
        b"~" => Meaning::Unclear,
        [b'~', ..] => Meaning::Deny,
        _ => Meaning::Allow,
    }
}

/// Reads the name of a user. `%u` and `%U` are the user of the service manager,
/// which is root for system services.
fn user(value: &[u8]) -> Meaning {
    let is_number = value.iter().all(u8::is_ascii_digit);
    if value.is_empty() || value == b"root" || value == b"%u" || value == b"%U" {
        Meaning::Off
    } else if is_number {
        if value.iter().all(|&byte| byte == b'0') {
            Meaning::Off
        } else {
            Meaning::On(1)
        }
    } else if value.first().is_some_and(u8::is_ascii_digit)
        || !value
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-.".contains(byte))
    {
        // systemd may refuse the name, or replaces a part of it.
        Meaning::Unclear
    } else {
        Meaning::On(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Protection as P;
    use ProtectionState as S;

    /// States after some lines, each with its file.
    fn after(lines: &[(usize, Protection, &str)]) -> (Tracker, Protections) {
        let mut tracker = Tracker::new();
        for &(file, protection, value) in lines {
            tracker.assign(protection, value.as_bytes(), Place { file, line: 1 });
        }
        let protections = tracker.protections();
        (tracker, protections)
    }

    fn state(protection: Protection, values: &[&str]) -> ProtectionState {
        let mut tracker = Tracker::new();
        for value in values {
            tracker.assign(protection, value.as_bytes(), Place { file: 0, line: 1 });
        }
        tracker.protections().state(protection)
    }

    fn widened(protection: Protection, lines: &[(usize, &str)]) -> bool {
        let mut tracker = Tracker::new();
        for &(file, value) in lines {
            tracker.assign(protection, value.as_bytes(), Place { file, line: 1 });
        }
        let protections = tracker.protections();
        let found = tracker
            .summaries(&protections)
            .any(|summary| summary.protection == protection && summary.widened);
        found
    }

    #[test]
    fn declaration_order() {
        for (index, protection) in P::ALL.into_iter().enumerate() {
            assert_eq!(protection as usize, index);
        }
    }

    #[test]
    fn single_values() {
        assert_eq!(state(P::NoNewPrivileges, &[]), S::NotSet);
        assert_eq!(state(P::NoNewPrivileges, &["yes"]), S::On);
        assert_eq!(state(P::NoNewPrivileges, &["no"]), S::Off);
        assert_eq!(state(P::NoNewPrivileges, &["yes", "no"]), S::Cancelled);
        assert_eq!(state(P::NoNewPrivileges, &["yes", "no", "yes"]), S::On);
        assert_eq!(state(P::NoNewPrivileges, &["ture"]), S::Unclear);
        assert_eq!(state(P::NoNewPrivileges, &["yes", ""]), S::Unclear);
        assert_eq!(state(P::ProtectSystem, &["strict"]), S::On);
        assert_eq!(state(P::ProtectSystem, &["Strict"]), S::Unclear);
        assert_eq!(state(P::ProtectHostname, &["yes:x"]), S::On);
        assert_eq!(state(P::ProtectHostname, &["no"]), S::Off);
        assert_eq!(state(P::ProtectProc, &["default"]), S::Off);
        assert_eq!(state(P::ProtectProc, &["invisible"]), S::On);
        assert_eq!(state(P::ProcSubset, &["pid", "all"]), S::Cancelled);
        assert_eq!(state(P::DevicePolicy, &["yes"]), S::Unclear);
    }

    #[test]
    fn lists() {
        assert_eq!(state(P::CapabilityBoundingSet, &[""]), S::On);
        assert_eq!(state(P::CapabilityBoundingSet, &["~"]), S::Off);
        assert_eq!(state(P::CapabilityBoundingSet, &["CAP_A", "~"]), S::Cancelled);
        assert_eq!(state(P::CapabilityBoundingSet, &["~CAP_A"]), S::On);
        assert_eq!(state(P::SystemCallFilter, &["@a", ""]), S::Cancelled);
        assert_eq!(state(P::SystemCallFilter, &["~"]), S::Unclear);
        assert_eq!(state(P::RestrictAddressFamilies, &["none"]), S::On);
        assert_eq!(state(P::RestrictNamespaces, &["yes", "no"]), S::Cancelled);
        assert_eq!(state(P::RestrictNamespaces, &["~user"]), S::On);
    }

    #[test]
    fn widened_lists_and_levels() {
        let filter = P::SystemCallFilter;
        // Several lines of one file belong together.
        assert!(!widened(filter, &[(0, "@a"), (0, "@b"), (0, "~@c")]));
        assert!(widened(filter, &[(0, "@a"), (1, "@b")]));
        assert!(!widened(filter, &[(0, "@a"), (1, "~@b")]));
        assert!(widened(filter, &[(0, "~@a"), (0, "@a")]));
        assert!(widened(filter, &[(0, "@a"), (1, ""), (1, "@b")]));
        assert!(!widened(filter, &[(0, ""), (0, "@a"), (0, "@b")]));
        let capabilities = P::CapabilityBoundingSet;
        assert!(!widened(capabilities, &[(0, "CAP_A"), (1, "")]));
        assert!(widened(capabilities, &[(0, "CAP_A"), (1, ""), (1, "CAP_B")]));
        assert!(widened(P::ProtectSystem, &[(0, "strict"), (0, "yes")]));
        assert!(!widened(P::ProtectSystem, &[(0, "yes"), (1, "full")]));
        assert!(!widened(P::ProtectHome, &[(0, "tmpfs"), (1, "yes")]));
    }

    #[test]
    fn users() {
        for value in ["", "root", "0", "000", "%u", "%U"] {
            assert_eq!(state(P::User, &[value]), S::Off);
        }
        for value in ["daemon", "1000", "_x-1", "a.b"] {
            assert_eq!(state(P::User, &[value]), S::On);
        }
        for value in ["%i", "\"root\"", "0x0", "+0", "a b"] {
            assert_eq!(state(P::User, &[value]), S::Unclear);
        }
        assert_eq!(state(P::User, &["daemon", "root"]), S::Cancelled);
    }

    #[test]
    fn dynamic_user_implies_others() {
        let (_, all) = after(&[(0, P::DynamicUser, "yes"), (0, P::NoNewPrivileges, "no")]);
        for protection in [
            P::User,
            P::NoNewPrivileges,
            P::RestrictSuidSgid,
            P::PrivateTmp,
            P::ProtectSystem,
            P::ProtectHome,
        ] {
            assert_eq!(all.state(protection), S::Implied);
        }
        assert_eq!(all.state(P::PrivateDevices), S::NotSet);
        let (_, all) = after(&[
            (0, P::DynamicUser, "yes"),
            (0, P::ProtectSystem, "no"),
            (0, P::User, "root"),
        ]);
        assert_eq!(all.state(P::ProtectSystem), S::Unclear);
        assert_eq!(all.state(P::User), S::Off);
        let (_, all) = after(&[(0, P::DynamicUser, "yes"), (1, P::DynamicUser, "no")]);
        assert_eq!(all.state(P::NoNewPrivileges), S::NotSet);
    }

    #[test]
    fn effects_of_other_settings() {
        let (_, all) = after(&[(0, P::PrivateDevices, "yes")]);
        assert_eq!(all.state(P::DevicePolicy), S::Implied);
        let (mut tracker, _) = after(&[(0, P::PrivateNetwork, "yes")]);
        tracker.other_network = true;
        let all = tracker.protections();
        assert_eq!(all.state(P::PrivateNetwork), S::Unclear);
    }
}
