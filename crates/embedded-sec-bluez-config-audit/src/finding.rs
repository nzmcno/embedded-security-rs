//! Results of an audit.

use core::fmt;

use crate::key::Key;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing. Often the default.
    Info,
    /// A little weaker than necessary; check that it is intended.
    Low,
    /// Clearly weaker than necessary, or not effective as written.
    Medium,
    /// Somebody nearby can control the device or gain its trust without anybody
    /// agreeing, a protection is missing completely, or BlueZ does not use the file.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// What was found. No variant carries text from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The line is malformed, or it is `Encoding` in the first section with another
    /// value than UTF-8. BlueZ ignores the whole file and uses its defaults, so only
    /// these were judged. Further malformed lines are not reported.
    FileRefused,
    /// The stated release is older or newer than those compared. It was judged like
    /// the nearest one.
    VersionUnchecked,
    /// The line has control characters, unusual blanks, invisible or text direction
    /// characters, or is no valid UTF-8, and may look different from what is read.
    MisleadingCharacter,
    /// BlueZ does not know this section, so nothing in it has an effect.
    SectionUnknown,
    /// BlueZ does not know this key in this section.
    KeyUnknown,
    /// The key has a language in brackets. It is a translation, which BlueZ does not
    /// read. `[C]` can mean the key itself. Not judged.
    KeyWithLanguage,
    /// The key belongs to another section or file. Here it has no effect.
    KeyMisplaced(Key),
    /// The key has the wrong letter case and no effect.
    KeyMisspelled(Key),
    /// The stated release does not use this key. It has no effect.
    KeyNotInVersion(Key),
    /// The setting protects, but older releases do not use it, and no release was
    /// stated. It was judged as effective.
    KeyNeedsVersion(Key),
    /// The key appears again. Only the last one counts.
    KeyRepeated(Key),
    /// BlueZ does not accept the value. The default was judged.
    ValueRefused(Key),
    /// Releases read the value differently, and no release was stated. It was judged
    /// like the newest one.
    ValueNeedsVersion(Key),

    /// Once discoverable, the device stays so for a day or longer.
    DiscoverableUnlimited,
    /// Once discoverable, the device stays so for more than an hour.
    DiscoverableLong,
    /// Others can pair although no program for pairing is registered that could ask
    /// the user. Releases before 5.51 behave like this after each start.
    PairableWithoutAgent,
    /// While a program for pairing is registered, others can pair at any time.
    PairableUnlimited,
    /// Somebody who poses as a paired device can pair anew without a question.
    RepairingWithoutQuestion,
    /// The program for pairing decides whether a paired device may pair anew
    /// without comparing numbers.
    RepairingAsks,
    /// The device uses a fixed address, by which it can be recognised.
    FixedAddress,
    /// A `limited` kind of privacy is documented for `ControllerMode=dual` only.
    PrivacyNotForMode,
    /// Pairing uses older cryptography.
    SecureConnectionsOff,
    /// Devices without Secure Connections can pair too.
    SecureConnectionsOptional,
    /// Keys made for debugging are kept and used again.
    DebugKeysKept,
    /// Both Bluetooth Classic and LE are in use.
    BothTransports,
    /// Experimental interfaces are open to local programs.
    ExperimentalOn,
    /// Unstable features of the kernel are switched on.
    KernelExperimentalOn,
    /// Interfaces for tests of BlueZ itself are switched on.
    TestingOn,
    /// Protected GATT characteristics accept an encryption key of less than 16
    /// bytes.
    ShortKeysAllowed,
    /// Permissions of GATT attributes are not checked.
    GattPermissionsOff,
    /// The security level needs `Testing=true`. Without it, or the option `--testing`
    /// of `bluetoothd`, it has no effect.
    GattSecurityIgnored,
    /// Local programs may write to services that BlueZ uses itself.
    ServicesWritable,
    /// Others can read the key by which the members of a device set are recognised. The
    /// default from 5.67 to 5.70, reported if the file sets such a key.
    SetKeyReadable,
    /// Bluetooth is switched on at the start.
    PoweredAtStart,

    /// Classic input devices may connect without being bonded. CVE-2023-45866.
    UnbondedInput,
    /// The same as [`UnbondedInput`](Self::UnbondedInput) by the default of releases
    /// before 5.71. The distribution may have changed the default.
    UnbondedInputByDefault,
    /// An LE input device that is not bonded is paired as soon as it needs that.
    AutomaticInputPairing,
    /// Network connections over Bluetooth are not encrypted.
    NetworkUnencrypted,
}

impl FindingKind {
    /// A stable code, such as `BLUEZ-UNBONDED-INPUT`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::FileRefused => "BLUEZ-FILE-REFUSED",
            Self::VersionUnchecked => "BLUEZ-VERSION-UNCHECKED",
            Self::MisleadingCharacter => "BLUEZ-MISLEADING-CHAR",
            Self::SectionUnknown => "BLUEZ-SECTION-UNKNOWN",
            Self::KeyUnknown => "BLUEZ-KEY-UNKNOWN",
            Self::KeyWithLanguage => "BLUEZ-KEY-WITH-LANGUAGE",
            Self::KeyMisplaced(_) => "BLUEZ-KEY-MISPLACED",
            Self::KeyMisspelled(_) => "BLUEZ-KEY-MISSPELLED",
            Self::KeyNotInVersion(_) => "BLUEZ-KEY-NOT-IN-VERSION",
            Self::KeyNeedsVersion(_) => "BLUEZ-KEY-NEEDS-VERSION",
            Self::KeyRepeated(_) => "BLUEZ-KEY-REPEATED",
            Self::ValueRefused(_) => "BLUEZ-VALUE-REFUSED",
            Self::ValueNeedsVersion(_) => "BLUEZ-VALUE-NEEDS-VERSION",
            Self::DiscoverableUnlimited => "BLUEZ-DISCOVERABLE-UNLIMITED",
            Self::DiscoverableLong => "BLUEZ-DISCOVERABLE-LONG",
            Self::PairableWithoutAgent => "BLUEZ-PAIRABLE-WITHOUT-AGENT",
            Self::PairableUnlimited => "BLUEZ-PAIRABLE-UNLIMITED",
            Self::RepairingWithoutQuestion => "BLUEZ-REPAIRING-WITHOUT-QUESTION",
            Self::RepairingAsks => "BLUEZ-REPAIRING-ASKS",
            Self::FixedAddress => "BLUEZ-FIXED-ADDRESS",
            Self::PrivacyNotForMode => "BLUEZ-PRIVACY-NOT-FOR-MODE",
            Self::SecureConnectionsOff => "BLUEZ-SECURE-CONNECTIONS-OFF",
            Self::SecureConnectionsOptional => "BLUEZ-SECURE-CONNECTIONS-OPTIONAL",
            Self::DebugKeysKept => "BLUEZ-DEBUG-KEYS-KEPT",
            Self::BothTransports => "BLUEZ-BOTH-TRANSPORTS",
            Self::ExperimentalOn => "BLUEZ-EXPERIMENTAL-ON",
            Self::KernelExperimentalOn => "BLUEZ-KERNEL-EXPERIMENTAL-ON",
            Self::TestingOn => "BLUEZ-TESTING-ON",
            Self::ShortKeysAllowed => "BLUEZ-SHORT-KEYS-ALLOWED",
            Self::GattPermissionsOff => "BLUEZ-GATT-PERMISSIONS-OFF",
            Self::GattSecurityIgnored => "BLUEZ-GATT-SECURITY-IGNORED",
            Self::ServicesWritable => "BLUEZ-SERVICES-WRITABLE",
            Self::SetKeyReadable => "BLUEZ-SET-KEY-READABLE",
            Self::PoweredAtStart => "BLUEZ-POWERED-AT-START",
            Self::UnbondedInput => "BLUEZ-UNBONDED-INPUT",
            Self::UnbondedInputByDefault => "BLUEZ-UNBONDED-INPUT-BY-DEFAULT",
            Self::AutomaticInputPairing => "BLUEZ-AUTOMATIC-INPUT-PAIRING",
            Self::NetworkUnencrypted => "BLUEZ-NETWORK-UNENCRYPTED",
        }
    }

    /// The setting that it is about.
    #[must_use]
    pub const fn key(self) -> Option<Key> {
        Some(match self {
            Self::FileRefused
            | Self::VersionUnchecked
            | Self::MisleadingCharacter
            | Self::SectionUnknown
            | Self::KeyUnknown
            | Self::KeyWithLanguage => return None,
            Self::KeyMisplaced(key)
            | Self::KeyMisspelled(key)
            | Self::KeyNotInVersion(key)
            | Self::KeyNeedsVersion(key)
            | Self::KeyRepeated(key)
            | Self::ValueRefused(key)
            | Self::ValueNeedsVersion(key) => key,
            Self::DiscoverableUnlimited | Self::DiscoverableLong => Key::DiscoverableTimeout,
            Self::PairableWithoutAgent => Key::AlwaysPairable,
            Self::PairableUnlimited => Key::PairableTimeout,
            Self::RepairingWithoutQuestion | Self::RepairingAsks => Key::JustWorksRepairing,
            Self::FixedAddress | Self::PrivacyNotForMode => Key::Privacy,
            Self::SecureConnectionsOff | Self::SecureConnectionsOptional => Key::SecureConnections,
            Self::DebugKeysKept => Key::DebugKeys,
            Self::BothTransports => Key::ControllerMode,
            Self::ExperimentalOn => Key::Experimental,
            Self::KernelExperimentalOn => Key::KernelExperimental,
            Self::TestingOn => Key::Testing,
            Self::ShortKeysAllowed => Key::KeySize,
            Self::GattPermissionsOff | Self::GattSecurityIgnored => Key::GattSecurity,
            Self::ServicesWritable => Key::ExportClaimedServices,
            Self::SetKeyReadable => Key::SetEncryption,
            Self::PoweredAtStart => Key::AutoEnable,
            Self::UnbondedInput | Self::UnbondedInputByDefault => Key::ClassicBondedOnly,
            Self::AutomaticInputPairing => Key::LeAutoSecurity,
            Self::NetworkUnencrypted => Key::DisableSecurity,
        })
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(key) = self.key() {
            write!(f, "{key}: ")?;
        }
        f.write_str(match self {
            Self::FileRefused => {
                "malformed line; BlueZ ignores the whole file, only defaults were judged"
            }
            Self::VersionUnchecked => "release was not compared; judged like the nearest one",
            Self::MisleadingCharacter => "characters that can hide what is read",
            Self::SectionUnknown => "unknown section; nothing in it has an effect",
            Self::KeyUnknown => "unknown key in this section; no effect",
            Self::KeyWithLanguage => "key with a language in brackets; not judged",
            Self::KeyMisplaced(_) => "belongs to this section of its file; no effect here",
            Self::KeyMisspelled(_) => "wrong letter case or place; no effect",
            Self::KeyNotInVersion(_) => "this release does not use the key; no effect",
            Self::KeyNeedsVersion(_) => "older releases do not use the key; state the release",
            Self::KeyRepeated(_) => "appears again; the last one counts",
            Self::ValueRefused(_) => {
                "BlueZ does not accept the value and uses the default; letter case, and \
                 blanks and comments behind the value, matter"
            }
            Self::ValueNeedsVersion(_) => {
                "releases read this value differently; state the release"
            }
            Self::DiscoverableUnlimited => {
                "once discoverable, the device stays so for a day or longer"
            }
            Self::DiscoverableLong => {
                "once discoverable, the device stays so for more than an hour"
            }
            Self::PairableWithoutAgent => "others can pair although no program asks the user",
            Self::PairableUnlimited => {
                "others can pair at any time while a program for pairing is registered"
            }
            Self::RepairingWithoutQuestion => {
                "who poses as a paired device can pair anew without a question"
            }
            Self::RepairingAsks => {
                "a paired device can pair anew if the program for pairing agrees"
            }
            Self::FixedAddress => "fixed address, by which the device can be recognised",
            Self::PrivacyNotForMode => {
                "this kind of privacy is documented for ControllerMode=dual only"
            }
            Self::SecureConnectionsOff => "pairing uses older cryptography",
            Self::SecureConnectionsOptional => {
                "devices without Secure Connections can pair too"
            }
            Self::DebugKeysKept => "keys made for debugging are kept and used again",
            Self::BothTransports => "Bluetooth Classic and LE are both in use",
            Self::ExperimentalOn => "experimental interfaces are open to local programs",
            Self::KernelExperimentalOn => "unstable features of the kernel are switched on",
            Self::TestingOn => "interfaces for tests of BlueZ are switched on",
            Self::ShortKeysAllowed => {
                "protected characteristics accept encryption keys of less than 16 bytes"
            }
            Self::GattPermissionsOff => "permissions of GATT attributes are not checked",
            Self::GattSecurityIgnored => "no effect without Testing=true or --testing",
            Self::ServicesWritable => {
                "local programs may write to services that BlueZ uses itself"
            }
            Self::SetKeyReadable => "others can read the key of the device set",
            Self::PoweredAtStart => "Bluetooth is switched on at the start",
            Self::UnbondedInput => {
                "Classic input devices may connect without being bonded (CVE-2023-45866)"
            }
            Self::UnbondedInputByDefault => {
                "Classic input devices may connect without being bonded (CVE-2023-45866), \
                 unless the distribution changed the default"
            }
            Self::AutomaticInputPairing => {
                "an LE input device is paired without a question if it needs that"
            }
            Self::NetworkUnencrypted => "network connections over Bluetooth are not encrypted",
        })
    }
}

/// One finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// The line, counted from 1. `None` if a default is the reason, or if it is not
    /// about the text.
    pub line: Option<u32>,
    /// The earlier line of a key that appears again.
    pub related: Option<u32>,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind, line: Option<u32>) -> Self {
        Self {
            severity,
            kind,
            line,
            related: None,
        }
    }

    pub(crate) const fn at(line: u32, severity: Severity, kind: FindingKind) -> Self {
        Self::new(severity, kind, Some(line))
    }

    pub(crate) const fn related_to(self, line: u32) -> Self {
        Self {
            related: Some(line),
            ..self
        }
    }
}

impl fmt::Display for Finding {
    /// For example `[info] BLUEZ-FIXED-ADDRESS: default: [General] Privacy: fixed
    /// address, by which the device can be recognised`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        match self.line {
            Some(line) => write!(f, "line {line}: ")?,
            None if self.kind.key().is_some() => f.write_str("default: ")?,
            None => {}
        }
        write!(f, "{}", self.kind)?;
        match self.related {
            Some(related) => write!(f, " (see line {related})"),
            None => Ok(()),
        }
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence [`highest_severity`](Self::highest_severity). Findings about the form of
/// the text come first, in reading order, then those about settings and defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: usize,
    highest: Option<Severity>,
}

impl<const N: usize> Findings<N> {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
            highest: None,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        self.highest = self.highest.max(Some(finding.severity));
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len = self.len.saturating_add(1);
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// The stored findings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Whether there is a finding of this kind. `None` if none is stored but some
    /// were dropped.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> Option<bool> {
        if self.iter().any(|finding| finding.kind == kind) {
            Some(true)
        } else if self.dropped > 0 {
            None
        } else {
            Some(false)
        }
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing was found, not even something that was dropped.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && self.dropped == 0
    }

    /// Number of findings that did not fit.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// The highest severity, including dropped findings.
    #[must_use]
    pub const fn highest_severity(&self) -> Option<Severity> {
        self.highest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn messages() {
        for (finding, expected) in [
            (
                Finding::at(3, Severity::High, FindingKind::FileRefused),
                "[high] BLUEZ-FILE-REFUSED: line 3: malformed line; BlueZ ignores the \
                 whole file, only defaults were judged",
            ),
            (
                Finding::new(Severity::Info, FindingKind::FixedAddress, None),
                "[info] BLUEZ-FIXED-ADDRESS: default: [General] Privacy: fixed address, by \
                 which the device can be recognised",
            ),
            (
                Finding::at(7, Severity::Low, FindingKind::KeyRepeated(Key::KeySize)).related_to(4),
                "[low] BLUEZ-KEY-REPEATED: line 7: [GATT] KeySize: appears again; the last \
                 one counts (see line 4)",
            ),
            (
                Finding::new(Severity::Low, FindingKind::VersionUnchecked, None),
                "[low] BLUEZ-VERSION-UNCHECKED: release was not compared; judged like the \
                 nearest one",
            ),
        ] {
            assert_eq!(finding.to_string(), expected);
        }
    }

    #[test]
    fn a_full_list_counts_on() {
        let mut findings = Findings::<1>::new();
        assert!(findings.is_empty());
        assert_eq!(findings.contains(FindingKind::KeyUnknown), Some(false));
        findings.push(Finding::at(1, Severity::Low, FindingKind::KeyUnknown));
        findings.push(Finding::at(2, Severity::High, FindingKind::UnbondedInput));
        assert_eq!((findings.len(), findings.dropped()), (1, 1));
        assert_eq!(findings.contains(FindingKind::KeyUnknown), Some(true));
        assert_eq!(findings.contains(FindingKind::UnbondedInput), None);
        assert_eq!(findings.highest_severity(), Some(Severity::High));

        let mut none = Findings::<0>::new();
        none.push(Finding::at(1, Severity::Low, FindingKind::KeyUnknown));
        assert!(!none.is_empty());
        assert_eq!(none.len(), 0);
    }
}
