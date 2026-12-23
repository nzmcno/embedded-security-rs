//! Judges what is in effect: settings where BlueZ accepts them, else defaults.

use crate::finding::{Finding, FindingKind, Severity};
use crate::key::{ConfigFile, Key};
use crate::settings::{Report, Settings};
use crate::value::{self, GattLevel, Mode, Privacy, Repairing, SecureConnections};
use crate::version::NEWEST;

const HOUR: u32 = 60 * 60;
const DAY: u32 = 24 * HOUR;

/// Releases that together show every way in which a single key has been read. A key
/// that changes in a new release may need another one here.
///
/// The errors of 5.67 to 5.69 with numbers are left out, since almost every number
/// would give a finding: a key size below 16 allows short keys in any case, and
/// [`Judge::pairing`] handles the timeouts.
const WAYS: [u8; 3] = [61, 64, NEWEST];

/// Reads a value for a release. See [`crate::value`].
type Read<T> = fn(&[u8], u8) -> Option<T>;

/// What is in effect, and the line it comes from. No line means the default.
#[derive(Clone, Copy)]
struct Effective<T> {
    value: T,
    line: Option<u32>,
}

struct Judge<'a, 'r> {
    settings: Settings<'a>,
    /// The number behind `5.`, or `None` if it is not known.
    release: Option<u8>,
    report: &'r mut Report<'r>,
}

/// Judges the settings of a file.
pub(crate) fn run<'r>(
    file: ConfigFile,
    settings: Settings<'_>,
    release: Option<u8>,
    report: &'r mut Report<'r>,
) {
    let mut judge = Judge {
        settings,
        release,
        report,
    };
    match file {
        ConfigFile::Main => {
            judge.visibility();
            judge.pairing();
            judge.address();
            judge.interfaces();
            judge.gatt();
            judge.start();
        }
        ConfigFile::Input => judge.input(),
        ConfigFile::Network => judge.network(),
    }
}

impl Judge<'_, '_> {
    fn found(&mut self, severity: Severity, kind: FindingKind, line: Option<u32>) {
        (self.report)(Finding::new(severity, kind, line));
    }

    /// The value that BlueZ uses. A value that it refuses gives a finding.
    fn effective<T: Copy + PartialEq>(
        &mut self,
        key: Key,
        default: T,
        read: Read<T>,
    ) -> Effective<T> {
        let default = Effective {
            value: default,
            line: None,
        };
        let Some(setting) = self.settings.get(key) else {
            return default;
        };
        let line = Some(setting.line);
        let value = read(setting.value, self.release.unwrap_or(NEWEST));
        let is_ambiguous = self.release.is_none()
            && WAYS
                .iter()
                .filter(|release| key.is_known_in(**release))
                .any(|release| read(setting.value, *release) != value);
        if is_ambiguous {
            self.found(Severity::Medium, FindingKind::ValueNeedsVersion(key), line);
        } else if value.is_none() {
            self.found(Severity::Medium, FindingKind::ValueRefused(key), line);
        }
        value.map_or(default, |value| Effective { value, line })
    }

    /// For a setting that protects: without a known release, it may have no effect.
    fn needs_version(&mut self, severity: Severity, key: Key, line: Option<u32>) {
        if self.release.is_none() && line.is_some() {
            self.found(severity, FindingKind::KeyNeedsVersion(key), line);
        }
    }

    fn visibility(&mut self) {
        let timeout = self.effective(Key::DiscoverableTimeout, 180, value::timeout);
        match timeout.value {
            0 | DAY.. => self.found(
                Severity::Medium,
                FindingKind::DiscoverableUnlimited,
                timeout.line,
            ),
            seconds if seconds > HOUR => {
                self.found(Severity::Low, FindingKind::DiscoverableLong, timeout.line);
            }
            _ => {}
        }
    }

    fn pairing(&mut self) {
        // Before 5.51 there is no such setting, and BlueZ pairs without an agent. Not
        // known counts as that.
        let default = !self
            .release
            .is_some_and(|release| Key::AlwaysPairable.is_known_in(release));
        let always = self.effective(Key::AlwaysPairable, default, value::boolean);
        if always.value {
            self.found(
                Severity::High,
                FindingKind::PairableWithoutAgent,
                always.line,
            );
        } else {
            self.needs_version(Severity::Medium, Key::AlwaysPairable, always.line);
        }

        let timeout = self.effective(Key::PairableTimeout, 0, value::timeout);
        if matches!(timeout.value, 0 | DAY..) {
            self.found(Severity::Low, FindingKind::PairableUnlimited, timeout.line);
        } else if self.release.is_none() {
            // 5.69 refuses every timeout. Then there is no limit.
            self.found(
                Severity::Info,
                FindingKind::ValueNeedsVersion(Key::PairableTimeout),
                timeout.line,
            );
        }

        let again = self.effective(
            Key::JustWorksRepairing,
            Repairing::Never,
            value::repairing,
        );
        match again.value {
            Repairing::Never => {}
            Repairing::Confirm => {
                self.found(Severity::Low, FindingKind::RepairingAsks, again.line);
            }
            Repairing::Always => self.found(
                Severity::High,
                FindingKind::RepairingWithoutQuestion,
                again.line,
            ),
        }

        let secure = self.effective(
            Key::SecureConnections,
            SecureConnections::On,
            value::secure_connections,
        );
        match secure.value {
            SecureConnections::Off => self.found(
                Severity::Medium,
                FindingKind::SecureConnectionsOff,
                secure.line,
            ),
            SecureConnections::On => self.found(
                Severity::Info,
                FindingKind::SecureConnectionsOptional,
                secure.line,
            ),
            SecureConnections::Only => {
                self.needs_version(Severity::Info, Key::SecureConnections, secure.line);
            }
        }

        let debug = self.effective(Key::DebugKeys, false, value::boolean);
        if debug.value {
            self.found(Severity::Medium, FindingKind::DebugKeysKept, debug.line);
        }
    }

    fn address(&mut self) {
        let mode = self.effective(Key::ControllerMode, Mode::Dual, value::mode);
        if mode.value == Mode::Dual {
            self.found(Severity::Info, FindingKind::BothTransports, mode.line);
        } else {
            self.needs_version(Severity::Info, Key::ControllerMode, mode.line);
        }

        let privacy = self.effective(Key::Privacy, Privacy::Off, value::privacy);
        if privacy.value == Privacy::Off {
            self.found(Severity::Info, FindingKind::FixedAddress, privacy.line);
            return;
        }
        self.needs_version(Severity::Info, Key::Privacy, privacy.line);
        if privacy.value == Privacy::Limited && mode.value != Mode::Dual {
            self.found(Severity::Low, FindingKind::PrivacyNotForMode, privacy.line);
        }
    }

    fn interfaces(&mut self) {
        let experimental = self.effective(Key::Experimental, false, value::experimental);
        if experimental.value {
            self.found(
                Severity::Low,
                FindingKind::ExperimentalOn,
                experimental.line,
            );
        }
        let kernel = self.effective(Key::KernelExperimental, false, value::features);
        if kernel.value {
            self.found(
                Severity::Low,
                FindingKind::KernelExperimentalOn,
                kernel.line,
            );
        }
        let writable = self.effective(
            Key::ExportClaimedServices,
            false,
            value::is_export_writable,
        );
        if writable.value {
            self.found(Severity::Low, FindingKind::ServicesWritable, writable.line);
        }
    }

    fn gatt(&mut self) {
        let size = self.effective(Key::KeySize, 0, value::key_size);
        if size.value < 16 {
            self.found(Severity::Info, FindingKind::ShortKeysAllowed, size.line);
        } else {
            self.needs_version(Severity::Info, Key::KeySize, size.line);
        }

        let testing = self.effective(Key::Testing, false, value::boolean);
        if testing.value {
            self.found(Severity::Medium, FindingKind::TestingOn, testing.line);
        }
        let level = self.effective(Key::GattSecurity, GattLevel::Auto, value::gatt_level);
        match (level.value, testing.value) {
            (GattLevel::Auto, _) => {}
            (GattLevel::Low, true) => {
                self.found(Severity::High, FindingKind::GattPermissionsOff, level.line);
            }
            (GattLevel::Raised, true) => {
                self.needs_version(Severity::Info, Key::GattSecurity, level.line);
            }
            (GattLevel::Low | GattLevel::Raised, false) => self.found(
                Severity::Medium,
                FindingKind::GattSecurityIgnored,
                level.line,
            ),
        }

        // Off by default from 5.67 to 5.70, although documented as on. Not known counts
        // as off. Without a key, the default does not matter.
        let default = self
            .release
            .is_some_and(|release| !matches!(release, 67..=70));
        let encrypted = self.effective(Key::SetEncryption, default, value::boolean);
        let has_reason = encrypted.line.is_some() || self.settings.has_set_key();
        if !encrypted.value && has_reason {
            self.found(Severity::Low, FindingKind::SetKeyReadable, encrypted.line);
        }
    }

    fn start(&mut self) {
        // Off by default before 5.65. Not known counts as on.
        let default = self.release.map_or(true, |release| release >= 65);
        let powered = self.effective(Key::AutoEnable, default, value::boolean);
        if powered.value {
            self.found(Severity::Info, FindingKind::PoweredAtStart, powered.line);
        }
    }

    fn input(&mut self) {
        // Off by default before 5.71. Not known counts as off.
        let default = self.release.is_some_and(|release| release >= 71);
        let bonded = self.effective(Key::ClassicBondedOnly, default, value::boolean);
        if bonded.value {
            self.needs_version(Severity::Medium, Key::ClassicBondedOnly, bonded.line);
        } else {
            let kind = if bonded.line.is_some() {
                FindingKind::UnbondedInput
            } else {
                FindingKind::UnbondedInputByDefault
            };
            self.found(Severity::High, kind, bonded.line);
        }

        let has_automatic = self
            .release
            .map_or(true, |release| Key::LeAutoSecurity.is_known_in(release));
        if has_automatic {
            let automatic = self.effective(Key::LeAutoSecurity, true, value::boolean);
            if automatic.value {
                self.found(
                    Severity::Info,
                    FindingKind::AutomaticInputPairing,
                    automatic.line,
                );
            } else {
                self.needs_version(Severity::Info, Key::LeAutoSecurity, automatic.line);
            }
        }
    }

    fn network(&mut self) {
        let open = self.effective(Key::DisableSecurity, false, value::boolean);
        if open.value {
            self.found(Severity::High, FindingKind::NetworkUnencrypted, open.line);
        }
    }
}
