//! Which kind of device a rule is about.
//!
//! A table holds usual device files. The conditions of a rule leave a part of them,
//! and the most serious kind in this part is reported.

use core::fmt;

use crate::finding::Severity;
use crate::pattern::{alternatives, can_match, covers};
use crate::rule::{Key, Operator, Token};

/// The kind of device that a rule is about, as far as its text says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DeviceKind {
    /// Device files that usually every user may open, such as `null`, `tty`, `fuse`,
    /// `net/tun`, `kvm`, `renderD128` and joysticks.
    UsuallyOpen,
    /// Clocks: `rtc0`, `ptp0`.
    Clock,
    /// Switches for radios: `rfkill`.
    RadioSwitch,
    /// GPIO.
    Gpio,
    /// I2C buses.
    I2c,
    /// SPI devices.
    Spi,
    /// Serial ports, modems included.
    Serial,
    /// Watchdogs.
    Watchdog,
    /// TPM and trusted execution environment.
    SecurityChip,
    /// Cameras and other video devices.
    Video,
    /// Sound, microphones included.
    Sound,
    /// Screens: `fb0`, `card0`.
    Display,
    /// USB devices as a whole.
    Usb,
    /// Virtual consoles, `console`, their content, and the kernel log.
    Console,
    /// Devices that pretend to be an input device: `uinput`, `uhid`.
    VirtualInput,
    /// Registers of devices: `uio0`, groups of `vfio`.
    DirectAccess,
    /// `hidraw0`, and the traffic of USB buses.
    RawInput,
    /// Keyboards, mice and touch screens.
    Input,
    /// Disks, flash memory, partitions, and what controls them.
    Storage,
    /// Main memory and I/O ports.
    Memory,
    /// The rule has no condition that restricts it to some devices.
    AllDevices,
    /// The text restricts the rule, but does not say to which kind of device.
    Unknown,
}

impl DeviceKind {
    /// Severities if every user may write and read. This crate's own judgement.
    const fn severities(self) -> (Severity, Severity) {
        use Severity::{High, Info, Low, Medium};
        match self {
            Self::UsuallyOpen => (Info, Info),
            Self::Clock => (Medium, Info),
            Self::RadioSwitch => (Low, Info),
            Self::Gpio | Self::Unknown => (Medium, Low),
            Self::I2c
            | Self::Spi
            | Self::Serial
            | Self::Watchdog
            | Self::SecurityChip
            | Self::Video
            | Self::Sound
            | Self::Display => (Medium, Medium),
            // Reading is usual: 0664 in the published rules.
            Self::Usb => (High, Info),
            Self::Console => (Medium, High),
            Self::VirtualInput | Self::DirectAccess => (High, Medium),
            Self::RawInput | Self::Input | Self::Storage | Self::Memory | Self::AllDevices => {
                (High, High)
            }
        }
    }

    /// How serious it is if others get `access`, bit 2 for writing and bit 4 for
    /// reading. `None` without both. `is_specific` says that the rule names certain
    /// devices of the kind.
    pub(crate) fn severity(self, access: u16, is_specific: bool) -> Option<Severity> {
        let (write, read) = self.severities();
        let write = (access & 2 != 0).then_some(write);
        let read = (access & 4 != 0).then_some(read);
        let severity = write.max(read)?;
        let is_smaller =
            is_specific && matches!(self, Self::Usb | Self::RawInput | Self::Input);
        Some(if is_smaller {
            severity.min(Severity::Medium)
        } else {
            severity
        })
    }

    /// Whether writing is as good as root.
    pub(crate) fn is_sensitive(self, is_specific: bool) -> bool {
        self.severity(2, is_specific) == Some(Severity::High)
    }

    /// How serious it is if an owner or group other than root has access. `None` if this
    /// is usual.
    pub(crate) fn severity_of_account(self, name: &[u8], is_group: bool) -> Option<Severity> {
        // Groups of the published rules.
        let (severity, usual): (Severity, &[&[u8]]) = match self {
            Self::AllDevices => (Severity::Medium, &[]),
            Self::Memory => (Severity::Medium, &[b"kmem"]),
            Self::Storage => (
                Severity::Low,
                &[b"disk", b"cdrom", b"floppy", b"tape", b"optical"],
            ),
            Self::VirtualInput => (Severity::Low, &[b"input", b"uinput"]),
            Self::DirectAccess => (Severity::Low, &[]),
            _ => return None,
        };
        let is_usual = is_group && usual.contains(&name);
        (!is_usual).then_some(severity)
    }

    /// Whether such a device can be connected over USB.
    const fn can_be_usb(self) -> bool {
        matches!(
            self,
            Self::Usb
                | Self::Serial
                | Self::Storage
                | Self::Input
                | Self::RawInput
                | Self::Video
                | Self::Sound
                | Self::UsuallyOpen
        )
    }
}

impl fmt::Display for DeviceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UsuallyOpen => "usually open",
            Self::Clock => "clock",
            Self::RadioSwitch => "radio switch",
            Self::Gpio => "GPIO",
            Self::I2c => "I2C",
            Self::Spi => "SPI",
            Self::Serial => "serial port",
            Self::Watchdog => "watchdog",
            Self::SecurityChip => "security chip",
            Self::Video => "video",
            Self::Sound => "sound",
            Self::Display => "display",
            Self::Usb => "USB",
            Self::Console => "console",
            Self::VirtualInput => "virtual input",
            Self::DirectAccess => "direct access to hardware",
            Self::RawInput => "raw input",
            Self::Input => "input",
            Self::Storage => "storage",
            Self::Memory => "memory",
            Self::AllDevices => "all devices",
            Self::Unknown => "kind of device not known from the text",
        })
    }
}

/// A usual device file. In the name, `#` is a digit, `@` a small letter, `%` a
/// capital letter and `*` any text.
pub(crate) struct Sample {
    pub(crate) name: &'static str,
    subsystem: &'static str,
    kind: DeviceKind,
}

const fn sample(name: &'static str, subsystem: &'static str, kind: DeviceKind) -> Sample {
    Sample {
        name,
        subsystem,
        kind,
    }
}

const SAMPLES: usize = 86;

pub(crate) static TABLE: [Sample; SAMPLES] = [
    sample("mem", "mem", DeviceKind::Memory),
    sample("kmem", "mem", DeviceKind::Memory),
    sample("port", "mem", DeviceKind::Memory),
    sample("null", "mem", DeviceKind::UsuallyOpen),
    sample("zero", "mem", DeviceKind::UsuallyOpen),
    sample("full", "mem", DeviceKind::UsuallyOpen),
    sample("random", "mem", DeviceKind::UsuallyOpen),
    sample("urandom", "mem", DeviceKind::UsuallyOpen),
    sample("kmsg", "mem", DeviceKind::Console),
    sample("tty", "tty", DeviceKind::UsuallyOpen),
    sample("ptmx", "tty", DeviceKind::UsuallyOpen),
    sample("console", "tty", DeviceKind::Console),
    sample("tty#*", "tty", DeviceKind::Console),
    sample("hvc#*", "tty", DeviceKind::Console),
    sample("vcs*", "vc", DeviceKind::Console),
    sample("tty%*", "tty", DeviceKind::Serial),
    sample("ttymxc#*", "tty", DeviceKind::Serial),
    sample("rfcomm#*", "tty", DeviceKind::Serial),
    sample("cdc-wdm#*", "usbmisc", DeviceKind::Serial),
    sample("sd@*", "block", DeviceKind::Storage),
    sample("hd@*", "block", DeviceKind::Storage),
    sample("vd@*", "block", DeviceKind::Storage),
    sample("xvd@*", "block", DeviceKind::Storage),
    sample("mmcblk#*", "block", DeviceKind::Storage),
    sample("mmcblk#rpmb", "mmc_rpmb", DeviceKind::Storage),
    sample("nvme#n#*", "block", DeviceKind::Storage),
    sample("nvme#*", "nvme", DeviceKind::Storage),
    sample("mtdblock#*", "block", DeviceKind::Storage),
    sample("ubiblock#*", "block", DeviceKind::Storage),
    sample("dm-#*", "block", DeviceKind::Storage),
    sample("md#*", "block", DeviceKind::Storage),
    sample("loop#*", "block", DeviceKind::Storage),
    sample("nbd#*", "block", DeviceKind::Storage),
    sample("ram#*", "block", DeviceKind::Storage),
    sample("zram#*", "block", DeviceKind::Storage),
    sample("sr#*", "block", DeviceKind::Storage),
    sample("fd#*", "block", DeviceKind::Storage),
    sample("mtd#*", "mtd", DeviceKind::Storage),
    sample("ubi#*", "ubi", DeviceKind::Storage),
    sample("sg#*", "scsi_generic", DeviceKind::Storage),
    sample("st#*", "scsi_tape", DeviceKind::Storage),
    sample("raw#*", "raw", DeviceKind::Storage),
    sample("*:*", "bsg", DeviceKind::Storage),
    sample("loop-control", "misc", DeviceKind::Storage),
    sample("device-mapper", "misc", DeviceKind::Storage),
    sample("btrfs-control", "misc", DeviceKind::Storage),
    sample("ubi_ctrl", "misc", DeviceKind::Storage),
    sample("event#*", "input", DeviceKind::Input),
    sample("mouse#*", "input", DeviceKind::Input),
    sample("mice", "input", DeviceKind::Input),
    sample("js#*", "input", DeviceKind::UsuallyOpen),
    sample("hidraw#*", "hidraw", DeviceKind::RawInput),
    sample("hiddev#*", "usbmisc", DeviceKind::RawInput),
    sample("usbmon#*", "usbmon", DeviceKind::RawInput),
    sample("uinput", "misc", DeviceKind::VirtualInput),
    sample("uhid", "misc", DeviceKind::VirtualInput),
    sample("#*-#*", "usb", DeviceKind::Usb),
    sample("usb#*", "usb", DeviceKind::Usb),
    sample("watchdog", "misc", DeviceKind::Watchdog),
    sample("watchdog#*", "watchdog", DeviceKind::Watchdog),
    sample("gpiochip#*", "gpio", DeviceKind::Gpio),
    sample("gpio#*", "gpio", DeviceKind::Gpio),
    sample("gpiomem*", "bcm2835-gpiomem", DeviceKind::Gpio),
    sample("i2c-#*", "i2c-dev", DeviceKind::I2c),
    sample("i2c-#*", "i2c", DeviceKind::I2c),
    sample("spidev#*", "spidev", DeviceKind::Spi),
    sample("spi#*", "spi", DeviceKind::Spi),
    sample("tpm#*", "tpm", DeviceKind::SecurityChip),
    sample("tpmrm#*", "tpmrm", DeviceKind::SecurityChip),
    sample("tee*", "tee", DeviceKind::SecurityChip),
    sample("video#*", "video4linux", DeviceKind::Video),
    sample("v4l-*", "video4linux", DeviceKind::Video),
    sample("media#*", "media", DeviceKind::Video),
    sample("pcm*", "sound", DeviceKind::Sound),
    sample("control%#*", "sound", DeviceKind::Sound),
    sample("seq", "sound", DeviceKind::Sound),
    sample("timer", "sound", DeviceKind::Sound),
    sample("fb#*", "graphics", DeviceKind::Display),
    sample("card#*", "drm", DeviceKind::Display),
    sample("renderD#*", "drm", DeviceKind::UsuallyOpen),
    sample("rtc#*", "rtc", DeviceKind::Clock),
    sample("ptp#*", "ptp", DeviceKind::Clock),
    sample("uio#*", "uio", DeviceKind::DirectAccess),
    // The real names are plain numbers, which would fit too many patterns.
    sample("vfio-group", "vfio", DeviceKind::DirectAccess),
    sample("rfkill", "misc", DeviceKind::RadioSwitch),
    sample("rfkill", "rfkill", DeviceKind::RadioSwitch),
];

/// More device files that are usually open. They stand apart to keep a rule for the
/// whole subsystem `misc` at its most serious kind.
const USUALLY_OPEN: [&str; 8] = [
    "fuse",
    "kvm",
    "tun",
    "udmabuf",
    "vfio",
    "vhost-net",
    "vhost-vsock",
    "vsock",
];

/// Entries of the table, one bit for each.
type Set = u128;

const ALL: Set = (1u128 << SAMPLES) - 1;

/// The bit of an entry.
const fn bit(index: usize) -> Set {
    1u128 << index
}

fn select(is_wanted: impl Fn(&Sample) -> bool) -> Set {
    let mut set: Set = 0;
    for (index, sample) in TABLE.iter().enumerate() {
        if is_wanted(sample) {
            set |= bit(index);
        }
    }
    set
}

fn subsystem(name: &[u8]) -> Set {
    select(|sample| sample.subsystem.as_bytes() == name)
}

fn usb() -> Set {
    subsystem(b"usb")
}

/// The most serious kind. Among equals, the later one in [`DeviceKind`].
fn worst(set: Set) -> Option<DeviceKind> {
    let kinds = TABLE
        .iter()
        .enumerate()
        .filter(|(index, _)| set & bit(*index) != 0)
        .map(|(_, sample)| sample.kind);
    kinds.max_by_key(|kind| {
        let (write, read) = kind.severities();
        (write.max(read), write, read, *kind as u8)
    })
}

/// The devices to which conditions restrict a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Scope {
    /// Entries of the table that are still possible.
    possible: Set,
    /// Entries that a condition on a parent device or property suggests. 0 if there
    /// is none.
    hint: Set,
    /// Names the usually open devices outside of the table, and nothing else.
    is_usually_open: bool,
    /// A condition picks certain devices, but not by a name in the table.
    pub(crate) is_specific: bool,
    /// Only the removal of devices.
    pub(crate) is_removal: bool,
}

impl Scope {
    pub(crate) const EVERYTHING: Self = Self {
        possible: ALL,
        hint: 0,
        is_usually_open: false,
        is_specific: false,
        is_removal: false,
    };

    /// Both restrictions together.
    pub(crate) const fn and(self, other: Self) -> Self {
        let both = self.hint & other.hint;
        Self {
            possible: self.possible & other.possible,
            hint: if both == 0 {
                self.hint | other.hint
            } else {
                both
            },
            is_usually_open: self.is_usually_open || other.is_usually_open,
            is_specific: self.is_specific || other.is_specific,
            is_removal: self.is_removal || other.is_removal,
        }
    }

    /// One restriction or the other.
    pub(crate) const fn or(self, other: Self) -> Self {
        Self {
            possible: self.possible | other.possible,
            hint: if self.hint == 0 || other.hint == 0 {
                0
            } else {
                self.hint | other.hint
            },
            is_usually_open: self.is_usually_open || other.is_usually_open,
            is_specific: self.is_specific && other.is_specific,
            is_removal: self.is_removal && other.is_removal,
        }
    }

    pub(crate) fn kind(self) -> DeviceKind {
        if self.possible == ALL {
            return match worst(self.hint) {
                Some(kind) => kind,
                None if self.is_specific => DeviceKind::Unknown,
                None => DeviceKind::AllDevices,
            };
        }
        if self.possible == 0 && self.is_usually_open {
            return DeviceKind::UsuallyOpen;
        }
        let at_usb = self.possible & select(|sample| sample.kind.can_be_usb());
        let is_at_usb = self.hint & usb() != 0 && at_usb != 0;
        let set = if is_at_usb { at_usb } else { self.possible };
        worst(set)
            .or_else(|| worst(self.hint))
            .unwrap_or(DeviceKind::Unknown)
    }

    /// What one condition leaves.
    pub(crate) fn of(token: Token, text: &[u8]) -> Self {
        let value = token.value(text);
        let everything = Self::EVERYTHING;
        let specific = Self {
            is_specific: token.operator != Operator::Unequal && !is_always_true(value)
                || token.operator == Operator::Unequal && value.is_empty(),
            ..everything
        };
        let hinted = |hint: Set| Self {
            hint: if specific.is_specific { hint } else { 0 },
            ..specific
        };
        // A whole class of devices, not certain ones.
        let class = |hint: Set| Self {
            is_specific: specific.is_specific && hint == 0,
            ..hinted(hint)
        };
        match token.key {
            Key::Kernel => Self::by_name(token, value),
            Key::Subsystem => Self::by_subsystem(token, value),
            Key::Action => Self {
                is_removal: token.operator != Operator::Unequal && value == b"remove",
                ..everything
            },
            Key::Kernels => specific,
            Key::Subsystems => {
                let hint = Self::by_subsystem(token, value).possible;
                class(if hint == ALL { 0 } else { hint })
            }
            Key::Devpath => hinted(select(|sample| {
                value
                    .split(|byte| b"/|*".contains(byte))
                    .any(|part| part == sample.subsystem.as_bytes())
            })),
            Key::Env => match token.attribute(text) {
                b"DEVNAME" => Self::by_name(token, value),
                b"SUBSYSTEM" => Self::by_subsystem(token, value),
                // Every device file has them.
                b"MAJOR" | b"MINOR" | b"DEVPATH" | b"ACTION" | b"SEQNUM"
                    if is_always_true(value) || value == b"?*" || value.is_empty() =>
                {
                    everything
                }
                b"DEVTYPE" => match value {
                    b"usb_device" | b"usb_interface" => class(usb()),
                    b"disk" | b"partition" | b"disk|partition" => class(subsystem(b"block")),
                    _ => specific,
                },
                b"ID_BUS" if value == b"usb" => class(usb()),
                name if name.starts_with(b"ID_INPUT") => class(subsystem(b"input")),
                name if name.starts_with(b"ID_FS_") || name.starts_with(b"ID_PART_") => {
                    class(subsystem(b"block"))
                }
                _ => specific,
            },
            Key::Attr | Key::Attrs => match token.attribute(text) {
                b"idVendor" | b"idProduct" => hinted(usb()),
                // Whether a device waits for this rule says nothing about which one it is.
                b"authorized" | b"authorized_default" => everything,
                _ => specific,
            },
            // Whether a program succeeds is not known.
            Key::Program => Self {
                is_specific: true,
                ..everything
            },
            Key::Driver
            | Key::Drivers
            | Key::Name
            | Key::Result
            | Key::Symlink
            | Key::Tag
            | Key::Tags
            | Key::Test => specific,
            // They do not restrict devices, or are no conditions.
            _ => everything,
        }
    }

    fn by_name(token: Token, value: &[u8]) -> Self {
        let is_unequal = token.operator == Operator::Unequal;
        let fits = |sample: &str| {
            alternatives(value).any(|pattern| {
                // `ENV{DEVNAME}` has the whole path.
                let pattern = pattern.strip_prefix(b"/dev/").unwrap_or(pattern);
                if is_unequal {
                    covers(pattern, sample, token.any_case)
                } else {
                    can_match(pattern, sample, token.any_case)
                }
            })
        };
        Self {
            possible: select(|sample| fits(sample.name) != is_unequal),
            is_usually_open: !is_unequal && USUALLY_OPEN.iter().any(|sample| fits(sample)),
            ..Self::EVERYTHING
        }
    }

    fn by_subsystem(token: Token, value: &[u8]) -> Self {
        let is_unequal = token.operator == Operator::Unequal;
        let fits = |sample: &str| {
            alternatives(value).any(|pattern| {
                if is_unequal {
                    covers(pattern, sample, token.any_case)
                } else {
                    can_match(pattern, sample, token.any_case)
                }
            })
        };
        Self {
            possible: select(|sample| fits(sample.subsystem) != is_unequal),
            ..Self::EVERYTHING
        }
    }

    /// What is left if every device is taken out that meets all `conditions` for
    /// certain. This holds for the rules that a `GOTO` skips.
    pub(crate) fn behind_jump(
        conditions: impl Iterator<Item = Token> + Clone,
        text: &[u8],
    ) -> Self {
        let mut all = conditions.clone();
        if let (Some(only), None) = (all.next(), all.next()) {
            return Self::of(only.opposite(), text);
        }
        let mut leaving = ALL;
        for token in conditions {
            // A device leaves for certain if the opposite cannot hold for it.
            let is_known = match token.key {
                Key::Kernel | Key::Subsystem => true,
                Key::Env => matches!(token.attribute(text), b"DEVNAME" | b"SUBSYSTEM"),
                _ => false,
            };
            leaving &= if is_known {
                !Self::of(token.opposite(), text).possible
            } else {
                0
            };
        }
        Self {
            possible: ALL & !leaving,
            ..Self::EVERYTHING
        }
    }

    /// The scope of a device file with this name, as in `static_node=` or a path.
    pub(crate) fn of_name(name: &[u8]) -> Self {
        let last = name.rsplit(|byte| *byte == b'/').next().unwrap_or_default();
        let is = |sample: &str| can_match(last, sample, false);
        Self {
            possible: select(|sample| is(sample.name)),
            is_usually_open: USUALLY_OPEN.iter().any(|sample| is(sample)),
            ..Self::EVERYTHING
        }
    }

    /// The scope of a path below `/sys`, by the names of its directories.
    pub(crate) fn of_directories(path: &[u8]) -> Self {
        Self {
            possible: select(|sample| {
                path.split(|byte| *byte == b'/')
                    .any(|part| part == sample.subsystem.as_bytes())
            }),
            ..Self::EVERYTHING
        }
    }
}

/// Whether the value also fits if there is nothing, or fits everything.
fn is_always_true(value: &[u8]) -> bool {
    alternatives(value).any(|pattern| pattern.iter().all(|byte| *byte == b'*'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::read;
    use std::vec::Vec;

    /// The scope of a rule with these conditions, and of the rules that it skips if
    /// `GOTO` follows them.
    fn scopes(text: &str) -> (Scope, Scope) {
        let mut text = text.as_bytes().to_vec();
        let rule = read(&mut text, |_, _| {});
        assert!(!rule.is_ignored);
        let tokens: Vec<Token> = rule.tokens().collect();
        let scope = tokens.iter().fold(Scope::EVERYTHING, |scope, token| {
            scope.and(Scope::of(*token, &text))
        });
        (scope, Scope::behind_jump(tokens.iter().copied(), &text))
    }

    fn kind(text: &str) -> DeviceKind {
        scopes(text).0.kind()
    }

    #[test]
    fn table() {
        for sample in &TABLE {
            // Limit of the comparison.
            assert!(sample.name.len() <= 30, "{}", sample.name);
            let name = sample
                .name
                .replace('#', "0")
                .replace('@', "a")
                .replace('%', "A");
            assert_ne!(Scope::of_name(name.as_bytes()).possible, 0, "{name}");
        }
    }

    #[test]
    fn kinds_by_name_and_subsystem() {
        for (text, expected) in [
            (r#"KERNEL=="mem""#, DeviceKind::Memory),
            (r#"KERNEL=="mem|null""#, DeviceKind::Memory),
            (r#"KERNEL=="null""#, DeviceKind::UsuallyOpen),
            (r#"KERNEL=="fuse""#, DeviceKind::UsuallyOpen),
            (r#"KERNEL=="fuse", SUBSYSTEM=="misc""#, DeviceKind::UsuallyOpen),
            (r#"KERNEL=="s[a-e][a-z]*""#, DeviceKind::Storage),
            (r#"KERNEL=="?da1""#, DeviceKind::Storage),
            (r#"SUBSYSTEM=="block""#, DeviceKind::Storage),
            (r#"SUBSYSTEM=="block", KERNEL!="sd*""#, DeviceKind::Storage),
            (r#"KERNEL=="ttyUSB[0-9]*""#, DeviceKind::Serial),
            (r#"KERNEL=="tty1""#, DeviceKind::Console),
            (r#"KERNEL=="tty*""#, DeviceKind::Console),
            (r#"SUBSYSTEM=="tty", ATTRS{idVendor}=="1209""#, DeviceKind::Serial),
            (r#"KERNEL=="event*""#, DeviceKind::Input),
            (r#"KERNEL=="js*""#, DeviceKind::UsuallyOpen),
            (r#"KERNEL=="hidraw*""#, DeviceKind::RawInput),
            (r#"KERNEL=="uinput""#, DeviceKind::VirtualInput),
            (r#"SUBSYSTEM=="usb""#, DeviceKind::Usb),
            (r#"KERNEL=="watchdog0""#, DeviceKind::Watchdog),
            (r#"SUBSYSTEM=="gpio""#, DeviceKind::Gpio),
            (r#"KERNEL=="i2c-[0-9]*""#, DeviceKind::I2c),
            (r#"SUBSYSTEM=="spidev""#, DeviceKind::Spi),
            (r#"KERNEL=="tpm*""#, DeviceKind::SecurityChip),
            (r#"KERNEL=="video0""#, DeviceKind::Video),
            (r#"SUBSYSTEM=="sound""#, DeviceKind::Sound),
            (r#"KERNEL=="fb0""#, DeviceKind::Display),
            (r#"KERNEL=="rtc0""#, DeviceKind::Clock),
            (r#"KERNEL=="uio*""#, DeviceKind::DirectAccess),
            (r#"KERNEL=="rfkill""#, DeviceKind::RadioSwitch),
            (r#"ENV{DEVNAME}=="/dev/mem""#, DeviceKind::Memory),
            (r#"KERNEL==i"MEM""#, DeviceKind::Memory),
            (r#"KERNEL=="own0""#, DeviceKind::Unknown),
        ] {
            assert_eq!(kind(text), expected, "{text}");
        }
    }

    #[test]
    fn kinds_by_other_conditions() {
        for (text, expected) in [
            (r#"ACTION=="add""#, DeviceKind::AllDevices),
            (r#"KERNEL=="*""#, DeviceKind::AllDevices),
            (r#"KERNEL=="?*""#, DeviceKind::AllDevices),
            (r#"KERNEL!="mem", ENV{MAJOR}=="?*""#, DeviceKind::Memory),
            (r#"SUBSYSTEM!="mem""#, DeviceKind::Storage),
            (r#"ENV{X}=="*""#, DeviceKind::AllDevices),
            (r#"ENV{X}!="1""#, DeviceKind::AllDevices),
            (r#"ENV{X}=="1""#, DeviceKind::Unknown),
            (r#"ATTR{idVendor}=="1209""#, DeviceKind::Usb),
            (r#"SUBSYSTEMS=="usb""#, DeviceKind::Usb),
            (r#"SUBSYSTEMS=="own""#, DeviceKind::Unknown),
            (r#"ENV{ID_INPUT_KEYBOARD}=="1""#, DeviceKind::Input),
            (r#"ENV{ID_FS_USAGE}=="filesystem""#, DeviceKind::Storage),
            (r#"DEVPATH=="*/block/*""#, DeviceKind::Storage),
        ] {
            assert_eq!(kind(text), expected, "{text}");
        }
    }

    #[test]
    fn certain_devices() {
        for (text, expected) in [
            (r#"SUBSYSTEM=="usb""#, false),
            (r#"SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device""#, false),
            (r#"SUBSYSTEM=="usb", ATTR{idVendor}=="1209""#, true),
            (r#"SUBSYSTEM=="usb", ATTR{authorized}=="0""#, false),
            (r#"SUBSYSTEMS=="own""#, true),
        ] {
            assert_eq!(scopes(text).0.is_specific, expected, "{text}");
        }
        assert!(scopes(r#"ACTION=="remove""#).0.is_removal);
        assert!(!scopes(r#"ACTION=="add|remove""#).0.is_removal);
    }

    #[test]
    fn behind_jumps() {
        for (text, expected) in [
            (r#"SUBSYSTEM!="usb""#, DeviceKind::Usb),
            (r#"KERNEL!="fuse""#, DeviceKind::UsuallyOpen),
            (r#"ACTION=="remove""#, DeviceKind::AllDevices),
            (r#"ENV{DEVTYPE}!="usb_device""#, DeviceKind::Usb),
            (r#"SUBSYSTEM=="mem""#, DeviceKind::Storage),
            // Memory devices stay if the second condition does not hold.
            (r#"SUBSYSTEM=="mem", ENV{X}=="1""#, DeviceKind::AllDevices),
            (r#"SUBSYSTEM=="mem", KERNEL=="mem""#, DeviceKind::Memory),
        ] {
            assert_eq!(scopes(text).1.kind(), expected, "{text}");
        }
        assert!(scopes(r#"ACTION!="remove""#).1.is_removal);
    }

    #[test]
    fn severities() {
        let specific = |kind: DeviceKind, access| kind.severity(access, true);
        assert_eq!(DeviceKind::Memory.severity(4, false), Some(Severity::High));
        assert_eq!(DeviceKind::Memory.severity(0, false), None);
        assert_eq!(DeviceKind::Usb.severity(4, false), Some(Severity::Info));
        assert_eq!(DeviceKind::Usb.severity(6, false), Some(Severity::High));
        assert_eq!(specific(DeviceKind::Usb, 6), Some(Severity::Medium));
        assert_eq!(specific(DeviceKind::Storage, 6), Some(Severity::High));
    }
}
