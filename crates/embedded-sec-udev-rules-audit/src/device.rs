//! Which kind of device a rule is about.
//!
//! A table holds usual device files. The conditions of a rule leave a part of them,
//! and the most serious kind in this part is reported.

use core::fmt;

use crate::finding::Severity;
use crate::pattern::{alternatives, can_match, covers, has_literal};
use crate::rule::{Key, Operator, Token};
use crate::value::has_signs;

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

    /// For comparing kinds: the higher severity, that for writing and that for reading.
    fn rank(self) -> (Severity, Severity, Severity) {
        let (write, read) = self.severities();
        (write.max(read), write, read)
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

const SAMPLES: usize = 101;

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
    sample("ng#n#*", "nvme-generic", DeviceKind::Storage),
    sample("pmem#*", "block", DeviceKind::Storage),
    sample("dax#*", "dax", DeviceKind::Storage),
    sample("bcache#*", "block", DeviceKind::Storage),
    sample("dasd@*", "block", DeviceKind::Storage),
    sample("drbd#*", "block", DeviceKind::Storage),
    sample("rbd#*", "block", DeviceKind::Storage),
    sample("ublkb#*", "block", DeviceKind::Storage),
    sample("zd#*", "block", DeviceKind::Storage),
    sample("msblk#*", "block", DeviceKind::Storage),
    sample("mspblk#*", "block", DeviceKind::Storage),
    sample("mtdblock#*", "block", DeviceKind::Storage),
    sample("ubiblock#*", "block", DeviceKind::Storage),
    sample("dm-#*", "block", DeviceKind::Storage),
    sample("md#*", "block", DeviceKind::Storage),
    sample("loop#*", "block", DeviceKind::Storage),
    sample("nbd#*", "block", DeviceKind::Storage),
    sample("ram#*", "block", DeviceKind::Storage),
    sample("zram#*", "block", DeviceKind::Storage),
    sample("sr#*", "block", DeviceKind::Storage),
    sample("scd#*", "block", DeviceKind::Storage),
    sample("fd#*", "block", DeviceKind::Storage),
    sample("mtd#*", "mtd", DeviceKind::Storage),
    sample("ubi#*", "ubi", DeviceKind::Storage),
    sample("sg#*", "scsi_generic", DeviceKind::Storage),
    sample("st#*", "scsi_tape", DeviceKind::Storage),
    sample("nst#*", "scsi_tape", DeviceKind::Storage),
    sample("raw#*", "raw", DeviceKind::Storage),
    // With `*:*`, every pattern with a star at its end would match.
    sample("#*:#*", "bsg", DeviceKind::Storage),
    sample("loop-control", "misc", DeviceKind::Storage),
    sample("device-mapper", "misc", DeviceKind::Storage),
    sample("btrfs-control", "misc", DeviceKind::Storage),
    sample("ubi_ctrl", "misc", DeviceKind::Storage),
    sample("event#*", "input", DeviceKind::Input),
    sample("mouse#*", "input", DeviceKind::Input),
    sample("mice", "input", DeviceKind::Input),
    sample("psaux", "misc", DeviceKind::Input),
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
    sample("msr#*", "msr", DeviceKind::DirectAccess),
    // The real names are plain numbers, which would fit too many patterns.
    sample("vfio-group", "vfio", DeviceKind::DirectAccess),
    sample("rfkill", "misc", DeviceKind::RadioSwitch),
    sample("rfkill", "rfkill", DeviceKind::RadioSwitch),
];

impl Sample {
    /// The directory below `/dev` and the name in it. Most are the same as the name that
    /// the kernel gives.
    fn place(&self) -> (&'static str, &'static str) {
        match (self.subsystem, self.name) {
            ("input", name) => ("input/", name),
            ("sound", name) => ("snd/", name),
            ("drm", name) => ("dri/", name),
            ("bsg", name) => ("bsg/", name),
            ("raw", name) => ("raw/", name),
            ("usb", _) => ("bus/usb/", "#*/#*"),
            ("usbmisc", "hiddev#*") => ("usb/", "hiddev#*"),
            ("misc", "device-mapper") => ("mapper/", "control"),
            ("msr", _) => ("cpu/", "#*/msr"),
            ("vfio", _) => ("vfio/", "#*"),
            (_, name) => ("", name),
        }
    }
}

/// More device files that are usually open, with their directory below `/dev`. They
/// stand apart to keep a rule for the whole subsystem `misc` at its most serious kind.
const USUALLY_OPEN: [(&str, &str); 8] = [
    ("", "fuse"),
    ("", "kvm"),
    ("net/", "tun"),
    ("", "udmabuf"),
    ("vfio/", "vfio"),
    ("", "vhost-net"),
    ("", "vhost-vsock"),
    ("", "vsock"),
];

/// Directories below `/dev`, and the subsystem of the devices or links in them.
static DIRECTORIES: [(&[u8], &[u8]); 11] = [
    (b"block", b"block"),
    (b"bsg", b"bsg"),
    (b"bus", b"usb"),
    (b"disk", b"block"),
    (b"dri", b"drm"),
    (b"input", b"input"),
    (b"mapper", b"block"),
    (b"raw", b"raw"),
    (b"snd", b"sound"),
    (b"v4l", b"video4linux"),
    (b"vfio", b"vfio"),
];

/// Subsystems of parent devices that have no device files, and the subsystem of the
/// devices below them.
const PARENTS: [(&str, &[u8]); 5] = [
    ("hid", b"hidraw"),
    ("memstick", b"block"),
    ("mmc", b"block"),
    ("nvme-subsystem", b"block"),
    ("scsi", b"block"),
];

/// Beginnings of the names of properties that all devices of a class have.
const COMMON_PROPERTIES: [&[u8]; 11] = [
    b"DEVLINKS",
    b"ID_FOR_SEAT",
    b"ID_MODEL",
    b"ID_REVISION",
    b"ID_SERIAL",
    b"ID_USB",
    b"ID_VENDOR",
    b"MODALIAS",
    b"PRODUCT",
    b"TAGS",
    b"USEC_",
];

/// Attributes that name a class of devices or a place, but no product.
const CLASS_ATTRIBUTES: [&[u8]; 11] = [
    b"bDeviceClass",
    b"bDeviceProtocol",
    b"bDeviceSubClass",
    b"bInterfaceClass",
    b"bInterfaceProtocol",
    b"bInterfaceSubClass",
    b"busnum",
    b"maxchild",
    b"removable",
    b"speed",
    b"version",
];

/// The longest path of a device file in the form of a sample.
const MAX_PATH: usize = 30;

/// The path of a device file, such as `/dev/input/event#*`.
struct DevicePath {
    bytes: [u8; MAX_PATH],
    len: usize,
}

impl DevicePath {
    fn new(directory: &str, name: &str) -> Self {
        let mut path = Self {
            bytes: [0; MAX_PATH],
            len: 0,
        };
        let parts = ["/dev/", directory, name];
        for byte in parts.iter().flat_map(|part| part.bytes()) {
            if let Some(place) = path.bytes.get_mut(path.len) {
                *place = byte;
                path.len = path.len.saturating_add(1);
            }
        }
        path
    }

    fn text(&self) -> &str {
        let bytes = self.bytes.get(..self.len).unwrap_or_default();
        core::str::from_utf8(bytes).unwrap_or_default()
    }
}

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
    kinds.max_by_key(|kind| (kind.rank(), *kind as u8))
}

/// The kind that all entries have. `None` if they differ or if there is none.
fn only_kind(set: Set) -> Option<DeviceKind> {
    let kind = worst(set)?;
    let same = select(|sample| sample.kind == kind);
    (set & !same == 0).then_some(kind)
}

/// The devices to which conditions restrict a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Scope {
    /// Entries of the table that are still possible.
    possible: Set,
    /// The same by conditions on the subsystem alone. It says what a device with a name
    /// is that the table does not have.
    of_subsystem: Set,
    /// Entries that a condition on a parent device or property suggests. 0 if there
    /// is none.
    hint: Set,
    /// Names one of the usually open devices outside of the table.
    is_usually_open: bool,
    /// Names also a device that neither the table nor the list has.
    has_unknown_name: bool,
    /// The device or a parent of it is a USB device.
    is_usb: bool,
    /// Something restricts the rule that the table does not explain.
    is_restricted: bool,
    /// A condition picks certain devices of a kind, such as one product.
    is_certain: bool,
    /// The same, but only for USB devices.
    is_certain_usb: bool,
    /// Only the removal of devices.
    pub(crate) is_removal: bool,
}

impl Scope {
    pub(crate) const EVERYTHING: Self = Self {
        possible: ALL,
        of_subsystem: ALL,
        hint: 0,
        is_usually_open: false,
        has_unknown_name: false,
        is_usb: false,
        is_restricted: false,
        is_certain: false,
        is_certain_usb: false,
        is_removal: false,
    };

    /// Both restrictions together.
    pub(crate) const fn and(self, other: Self) -> Self {
        let both = self.hint & other.hint;
        Self {
            possible: self.possible & other.possible,
            of_subsystem: self.of_subsystem & other.of_subsystem,
            hint: if both == 0 {
                self.hint | other.hint
            } else {
                both
            },
            is_usually_open: self.is_usually_open || other.is_usually_open,
            has_unknown_name: self.has_unknown_name || other.has_unknown_name,
            is_usb: self.is_usb || other.is_usb,
            is_restricted: self.is_restricted || other.is_restricted,
            is_certain: self.is_certain || other.is_certain,
            is_certain_usb: self.is_certain_usb || other.is_certain_usb,
            is_removal: self.is_removal || other.is_removal,
        }
    }

    /// One restriction or the other.
    pub(crate) const fn or(self, other: Self) -> Self {
        Self {
            possible: self.possible | other.possible,
            of_subsystem: self.of_subsystem | other.of_subsystem,
            hint: if self.hint == 0 || other.hint == 0 {
                0
            } else {
                self.hint | other.hint
            },
            is_usually_open: self.is_usually_open || other.is_usually_open,
            has_unknown_name: self.has_unknown_name || other.has_unknown_name,
            is_usb: self.is_usb && other.is_usb,
            is_restricted: self.is_restricted && other.is_restricted,
            is_certain: self.is_certain && other.is_certain,
            is_certain_usb: self.is_certain_usb && other.is_certain_usb,
            is_removal: self.is_removal && other.is_removal,
        }
    }

    pub(crate) fn kind(self) -> DeviceKind {
        if self.possible == ALL {
            return match worst(self.hint) {
                Some(kind) => kind,
                None if self.is_restricted => DeviceKind::Unknown,
                None => DeviceKind::AllDevices,
            };
        }
        let at_usb = self.possible & select(|sample| sample.kind.can_be_usb());
        let set = if self.is_usb && at_usb != 0 {
            at_usb
        } else {
            self.possible
        };
        let known = worst(set).or(self.is_usually_open.then_some(DeviceKind::UsuallyOpen));
        // What a device is that has a name of its own.
        let unknown = (self.has_unknown_name || known.is_none()).then(|| {
            only_kind(self.of_subsystem)
                .or_else(|| worst(self.hint))
                .unwrap_or(DeviceKind::Unknown)
        });
        unknown
            .into_iter()
            .chain(known)
            .max_by_key(|kind| kind.rank())
            .unwrap_or(DeviceKind::Unknown)
    }

    /// Whether the rule names certain devices of the kind.
    pub(crate) fn is_specific(self) -> bool {
        self.is_certain
            || self.is_certain_usb && (self.is_usb || self.kind() == DeviceKind::Usb)
    }

    /// What one condition leaves.
    pub(crate) fn of(token: Token, text: &[u8]) -> Self {
        let value = token.value(text);
        let is_unequal = token.operator == Operator::Unequal;
        let everything = Self::EVERYTHING;
        let is_restricted = if is_unequal {
            value.is_empty()
        } else {
            !is_always_true(value)
        };
        let restricted = Self {
            is_restricted,
            ..everything
        };
        // Certain devices, if every alternative has a character that says so.
        let certain = |says_so: fn(u8) -> bool| Self {
            is_certain: is_restricted
                && alternatives(value).all(|pattern| has_literal(pattern, says_so)),
            ..restricted
        };
        // A whole class of devices, not certain ones.
        let class = |hint: Set| Self {
            hint: if is_restricted { hint } else { 0 },
            ..restricted
        };
        let at_usb = |scope: Self| Self {
            hint: if is_restricted { usb() } else { 0 },
            is_usb: is_restricted,
            ..scope
        };
        match token.key {
            Key::Kernel => Self::by_name(token, value),
            Key::Subsystem => Self::by_subsystem(token, value),
            Key::Action => Self {
                is_removal: !is_unequal && value == b"remove",
                ..everything
            },
            // Every device has a name. Most have a driver, or a parent with one.
            Key::Kernels | Key::Drivers | Key::Subsystems if fits_all_names(value) => everything,
            // Names without a number, such as `usb*`, stand for many devices.
            Key::Kernels => certain(|byte| byte.is_ascii_digit()),
            Key::Subsystems if value == b"usb" => at_usb(restricted),
            Key::Subsystems if is_unequal => restricted,
            Key::Subsystems => {
                let fits = |name: &str| {
                    alternatives(value).any(|pattern| can_match(pattern, name, token.any_case))
                };
                class(select(|sample| {
                    fits(sample.subsystem)
                        || PARENTS.iter().any(|(parent, below)| {
                            *below == sample.subsystem.as_bytes() && fits(parent)
                        })
                }))
            }
            Key::Devpath if fits_all_paths(value) => everything,
            Key::Devpath => Self {
                hint: class(select(|sample| {
                    value
                        .split(|byte| b"/|*".contains(byte))
                        .any(|part| part == sample.subsystem.as_bytes())
                }))
                .hint,
                ..certain(|byte| byte.is_ascii_digit())
            },
            Key::Env => match token.attribute(text) {
                b"DEVNAME" => Self::by_name(token, value),
                b"SUBSYSTEM" => Self::by_subsystem(token, value),
                b"ACTION" | b"SEQNUM" => everything,
                // Every device file has them.
                b"MAJOR" | b"MINOR" | b"DEVPATH"
                    if fits_all_names(value) || value.is_empty() =>
                {
                    everything
                }
                b"DEVTYPE" if alternatives(value).all(|name| name.starts_with(b"usb_")) => {
                    at_usb(restricted)
                }
                b"DEVTYPE"
                    if alternatives(value)
                        .all(|name| name == b"disk" || name.starts_with(b"part")) =>
                {
                    class(subsystem(b"block"))
                }
                b"ID_BUS" if value == b"usb" => at_usb(restricted),
                b"MAJOR" | b"MINOR" | b"DEVPATH" | b"DEVTYPE" | b"ID_BUS" | b"ID_SEAT"
                | b"ID_TYPE" | b"ID_USB_DRIVER" | b"ID_USB_INTERFACES" => restricted,
                // Usually open to every user.
                b"ID_INPUT_JOYSTICK" => Self {
                    is_certain: is_restricted,
                    ..class(subsystem(b"input"))
                },
                name if name.starts_with(b"ID_INPUT") => class(subsystem(b"input")),
                name if name.starts_with(b"ID_FS_") || name.starts_with(b"ID_PART_") => {
                    class(subsystem(b"block"))
                }
                name if name.starts_with(b"ID_PATH") => certain(|byte| byte.is_ascii_digit()),
                name if COMMON_PROPERTIES.iter().any(|known| name.starts_with(known)) => {
                    certain(|_| true)
                }
                // That the property exists already says which devices are meant.
                _ => Self {
                    is_certain: is_restricted,
                    ..restricted
                },
            },
            Key::Attr | Key::Attrs => match token.attribute(text) {
                b"idVendor" | b"idProduct" => at_usb(certain(|_| true)),
                // Whether a device waits for this rule says nothing about which one it is.
                b"authorized" | b"authorized_default" => everything,
                // `[dmi/id]product_name` is about another device, mostly the computer.
                name if name.starts_with(b"[") => everything,
                name if CLASS_ATTRIBUTES.contains(&name) => restricted,
                _ => certain(|_| true),
            },
            // The same for `TEST=="/sys/..."` and `TEST=="[net/eth0]..."`.
            Key::Test if matches!(value.first(), Some(b'/' | b'[')) && !has_signs(value) => {
                everything
            }
            // Whether a program succeeds is not known.
            Key::Program => Self {
                is_restricted: true,
                ..everything
            },
            Key::Driver
            | Key::Drivers
            | Key::Name
            | Key::Result
            | Key::Symlink
            | Key::Tag
            | Key::Tags
            | Key::Test => restricted,
            // They do not restrict devices, or are no conditions.
            _ => everything,
        }
    }

    fn by_name(token: Token, value: &[u8]) -> Self {
        let is_unequal = token.operator == Operator::Unequal;
        // `ENV{DEVNAME}` has the whole path.
        let is_path = token.key == Key::Env;
        let can_be = |pattern: &[u8], (directory, name): (&str, &str)| {
            can_match(pattern, name, token.any_case)
                || is_path
                    && can_match(
                        pattern,
                        DevicePath::new(directory, name).text(),
                        token.any_case,
                    )
        };
        let is_out = |(directory, name): (&str, &str)| {
            alternatives(value).any(|pattern| {
                if is_path {
                    covers(
                        pattern,
                        DevicePath::new(directory, name).text(),
                        token.any_case,
                    )
                } else {
                    covers(pattern, name, token.any_case)
                }
            })
        };
        let place = |sample: &Sample| {
            if is_path {
                sample.place()
            } else {
                ("", sample.name)
            }
        };
        if is_unequal {
            return Self {
                possible: select(|sample| !is_out(place(sample))),
                ..Self::EVERYTHING
            };
        }
        let is_known = |pattern: &[u8]| {
            TABLE.iter().any(|sample| can_be(pattern, place(sample)))
                || USUALLY_OPEN.iter().any(|open| can_be(pattern, *open))
        };
        Self {
            possible: select(|sample| {
                alternatives(value).any(|pattern| can_be(pattern, place(sample)))
            }),
            is_usually_open: USUALLY_OPEN
                .iter()
                .any(|open| alternatives(value).any(|pattern| can_be(pattern, *open))),
            has_unknown_name: alternatives(value).any(|pattern| !is_known(pattern)),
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
        let possible = select(|sample| fits(sample.subsystem) != is_unequal);
        Self {
            possible,
            of_subsystem: possible,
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
            if !matches!(only.key, Key::Attr | Key::Attrs) {
                return Self::of(only.opposite(), text);
            }
            // The condition is false for a device without the attribute, with `!=` too.
            // So all of these stay. Only USB devices have these two for certain.
            let is_product = matches!(only.attribute(text), b"idVendor" | b"idProduct");
            return Self {
                is_certain_usb: is_product && Self::of(only.opposite(), text).is_certain,
                ..Self::EVERYTHING
            };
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
        let path = name.strip_prefix(b"/dev/").unwrap_or(name);
        let mut parts = path
            .split(|byte| *byte == b'/')
            .filter(|part| !part.is_empty() && *part != b".");
        let first = parts.next().unwrap_or_default();
        let last = parts.last().unwrap_or(first);
        let directory = DIRECTORIES.iter().find(|(name, _)| *name == first);
        let is = |(place, name): (&str, &str), kernel_name: &str| {
            let full = DevicePath::new(place, name);
            let below_dev = full.text().strip_prefix("/dev/").unwrap_or_default();
            // In a directory that is known, a name alone says nothing:
            // `disk/by-label/null` is a disk.
            can_match(path, below_dev, false)
                || directory.is_none() && can_match(last, kernel_name, false)
        };
        let scope = Self {
            possible: select(|sample| is(sample.place(), sample.name)),
            is_usually_open: USUALLY_OPEN.iter().any(|open| is(*open, open.1)),
            ..Self::EVERYTHING
        };
        match directory {
            // A link, a directory, or a device that the table does not have.
            Some((_, name)) if scope.possible == 0 && !scope.is_usually_open => Self {
                possible: subsystem(name),
                ..scope
            },
            _ => scope,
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

/// Whether the pattern fits every text that is not empty, as `?*` does.
fn is_any_text(pattern: &[u8]) -> bool {
    pattern.contains(&b'*')
        && pattern.iter().all(|byte| matches!(byte, b'*' | b'?'))
        && pattern.iter().filter(|byte| **byte == b'?').count() <= 1
}

fn fits_all_names(value: &[u8]) -> bool {
    alternatives(value).any(is_any_text)
}

/// The same for `DEVPATH`, which always begins with `/devices/`.
fn fits_all_paths(value: &[u8]) -> bool {
    alternatives(value).any(|pattern| {
        let rest = pattern
            .strip_prefix(b"/devices/")
            .or_else(|| pattern.strip_prefix(b"/"))
            .unwrap_or(pattern);
        is_any_text(rest)
    })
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
        // Paths fit into their buffer.
        let places = TABLE.iter().map(Sample::place).chain(USUALLY_OPEN);
        for (directory, name) in places {
            let path = std::format!("/dev/{directory}{name}");
            assert_eq!(DevicePath::new(directory, name).text(), path);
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
            // `ENV{DEVNAME}` has the directory too.
            (r#"ENV{DEVNAME}=="/dev/input/event0""#, DeviceKind::Input),
            (r#"ENV{DEVNAME}=="*/event*""#, DeviceKind::Input),
            (r#"ENV{DEVNAME}=="/dev/net/tun""#, DeviceKind::UsuallyOpen),
            (r#"ENV{DEVNAME}=="/dev/bus/usb/*""#, DeviceKind::Usb),
            (r#"ENV{DEVNAME}!="mem", KERNEL=="mem""#, DeviceKind::Memory),
            // The subsystem says what a name means that is not in the table.
            (r#"SUBSYSTEM=="block", KERNEL=="own0""#, DeviceKind::Storage),
            (r#"SUBSYSTEM=="misc", KERNEL=="own0""#, DeviceKind::Unknown),
            (r#"KERNEL=="null|own0""#, DeviceKind::Unknown),
            (r#"KERNEL=="fuse|own0""#, DeviceKind::Unknown),
            (r#"KERNEL=="mem|own0""#, DeviceKind::Memory),
            (r#"KERNEL=="pmem0""#, DeviceKind::Storage),
            (r#"KERNEL=="nst0""#, DeviceKind::Storage),
        ] {
            assert_eq!(kind(text), expected, "{text}");
        }
    }

    #[test]
    fn kinds_by_path() {
        for (path, expected) in [
            ("/dev/mem", DeviceKind::Memory),
            ("net/tun", DeviceKind::UsuallyOpen),
            ("snd/seq", DeviceKind::Sound),
            ("mapper/control", DeviceKind::Storage),
            ("/dev/bus/usb/001/002", DeviceKind::Usb),
            ("/dev/input", DeviceKind::Input),
            ("/dev/input/", DeviceKind::Input),
            ("/dev/input/js0", DeviceKind::UsuallyOpen),
            ("/dev/disk/by-id/own", DeviceKind::Storage),
            ("/dev/disk/by-label/null", DeviceKind::Storage),
            ("/dev/own", DeviceKind::Unknown),
        ] {
            assert_eq!(Scope::of_name(path.as_bytes()).kind(), expected, "{path}");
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
            // True for every device, or about another one.
            (r#"KERNELS=="?*""#, DeviceKind::AllDevices),
            (r#"SUBSYSTEMS=="?*""#, DeviceKind::AllDevices),
            (r#"DEVPATH=="/devices/*""#, DeviceKind::AllDevices),
            (r#"TEST=="/sys/own""#, DeviceKind::AllDevices),
            (r#"TEST=="/sys$devpath/own""#, DeviceKind::Unknown),
            (r#"TEST=="own""#, DeviceKind::Unknown),
            (r#"ATTR{[dmi/id]board_name}=="own""#, DeviceKind::AllDevices),
            (r#"ENV{ACTION}=="add""#, DeviceKind::AllDevices),
            (r#"DRIVERS=="own""#, DeviceKind::Unknown),
            // Parents.
            (r#"SUBSYSTEMS=="scsi""#, DeviceKind::Storage),
            (r#"SUBSYSTEMS=="hid""#, DeviceKind::RawInput),
            (r#"ENV{DEVTYPE}=="usb_*""#, DeviceKind::Usb),
            (r#"ENV{DEVTYPE}=="partition|disk""#, DeviceKind::Storage),
            (r#"SUBSYSTEMS=="usb", KERNEL=="uio*|ttyS*""#, DeviceKind::Serial),
            (r#"SUBSYSTEMS=="usb|pci", KERNEL=="uio*|ttyS*""#, DeviceKind::DirectAccess),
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
            (r#"SUBSYSTEM=="usb", ATTR{idVendor}=="?*""#, false),
            (r#"SUBSYSTEM=="usb", ATTR{idVendor}=="1209|*[0-9]""#, false),
            (r#"SUBSYSTEM=="usb", ENV{ID_SERIAL}=="?*""#, false),
            (r#"SUBSYSTEM=="usb", ENV{ID_SERIAL}=="own*""#, true),
            (r#"SUBSYSTEM=="usb", ENV{OWN}=="?*""#, true),
            (r#"ATTRS{bInterfaceClass}=="03""#, false),
            (r#"KERNELS=="1-1.2""#, true),
            (r#"KERNELS=="usb*""#, false),
            (r#"SUBSYSTEMS=="own""#, false),
            (r#"DRIVERS=="own""#, false),
            (r#"TAG=="own""#, false),
            (r#"PROGRAM=="/usr/bin/own""#, false),
        ] {
            assert_eq!(scopes(text).0.is_specific(), expected, "{text}");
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
            // Devices without the attribute stay.
            (r#"ATTR{idVendor}!="1209""#, DeviceKind::AllDevices),
            (r#"ATTRS{own}!="1""#, DeviceKind::AllDevices),
        ] {
            assert_eq!(scopes(text).1.kind(), expected, "{text}");
        }
        // USB devices without the attribute do not exist.
        let left = scopes(r#"ATTR{idVendor}!="1209""#).1;
        assert!(!left.is_specific());
        assert!(left.and(scopes(r#"SUBSYSTEM=="usb""#).0).is_specific());
        assert!(!left.and(scopes(r#"KERNEL=="hidraw*""#).0).is_specific());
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
