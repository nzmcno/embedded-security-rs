//! Rules for single types on this device: memory, kernel interfaces, file systems
//! without rights of their own, integrity.

use crate::entry::{Entry, Opt, Options};
use crate::family::Family;
use crate::finding::{FindingKind, Severity};
use crate::place::Place;
use crate::text::Text;
use crate::Reader;

use FindingKind as Kind;
use Severity::{High, Info, Low, Medium};

/// Takes the findings of one line.
pub(crate) type Emit<'e> = &'e mut dyn FnMut(Severity, FindingKind);

/// What is known about an entry besides its text.
pub(crate) struct Facts {
    pub family: Family,
    /// What the mount point is for.
    pub purpose: Place,
    pub reader: Reader,
    pub is_read_only: bool,
}

pub(crate) fn check(entry: &Entry<'_>, facts: &Facts, emit: Emit<'_>) {
    let options = entry.options;
    match facts.family {
        Family::Tmpfs => {
            size(options, emit);
            memory_mode(options, facts, true, emit);
        }
        Family::Ramfs => {
            emit(Medium, Kind::SizeUnlimited);
            memory_mode(options, facts, false, emit);
        }
        Family::Devtmpfs => memory_mode(options, facts, false, emit),
        Family::Devpts => terminals(options, emit),
        Family::Proc => processes(options, emit),
        Family::Debugfs => {
            emit(Medium, Kind::DebugMounted);
            debug_rights(options, High, emit);
        }
        Family::Tracefs | Family::Configfs => {
            emit(Low, Kind::DebugMounted);
            debug_rights(options, Medium, emit);
        }
        Family::Usbfs => {
            emit(Low, Kind::UsbInterface);
            usb_rights(options, &["devmode"], emit);
        }
        Family::UsbFunction => {
            emit(Info, Kind::KernelNotJudged);
            usb_rights(options, &["mode", "rmode", "fmode"], emit);
        }
        Family::Kernel => emit(Info, Kind::KernelNotJudged),
        Family::Fat | Family::Ntfs => masks(options, facts, emit),
        Family::Swap => {
            if !is_device_mapper(entry.source) && !entry.source.starts_with("/dev/zram") {
                emit(Info, Kind::SwapPlain);
            }
        }
        Family::Unknown => emit(Medium, Kind::TypeUnknown),
        // The kernel part is known, the program behind it is not.
        Family::Fuse => emit(Low, Kind::TypeUnknown),
        Family::Open if !options.has(&["remount"]) => emit(Low, Kind::TypeOpen),
        _ => {}
    }
    if options
        .last(&["errors"])
        .is_some_and(|errors| errors.text().is("continue"))
    {
        emit(Low, Kind::ErrorsContinue);
    }
    if options
        .last(&["acl", "noacl"])
        .is_some_and(|acl| acl.name.is("noacl"))
    {
        emit(Low, Kind::AclOff);
    }
    integrity(entry, facts, emit);
}

fn is_device_mapper(source: Text<'_>) -> bool {
    source.starts_with("/dev/mapper/") || source.starts_with("/dev/dm-")
}

/// A number as `size` and `nr_inodes` take it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Amount {
    Zero,
    /// More than 50 percent.
    AboveHalf,
    Limited,
    Unclear,
}

fn amount(value: Text<'_>, may_have_percent: bool) -> Amount {
    let mut number = 0_u32;
    let mut has_digits = false;
    let mut unit = None;
    for byte in value.bytes() {
        match byte {
            _ if unit.is_some() => return Amount::Unclear,
            b'0'..=b'9' => {
                has_digits = true;
                number = number
                    .saturating_mul(10)
                    .saturating_add(u32::from(byte - b'0'));
            }
            b'%' if may_have_percent => unit = Some(byte),
            b'k' | b'K' | b'm' | b'M' | b'g' | b'G' => unit = Some(byte),
            _ => return Amount::Unclear,
        }
    }
    if !has_digits {
        Amount::Unclear
    } else if number == 0 {
        Amount::Zero
    } else if unit == Some(b'%') && number > 50 {
        Amount::AboveHalf
    } else {
        Amount::Limited
    }
}

fn size(options: Options<'_>, emit: Emit<'_>) {
    match options.last(&["size", "nr_blocks"]) {
        None => emit(Low, Kind::SizeByDefault),
        Some(option) => match amount(option.text(), option.name.is("size")) {
            Amount::Zero => emit(Medium, Kind::SizeUnlimited),
            Amount::AboveHalf => emit(Low, Kind::SizeLarge),
            Amount::Limited => {}
            Amount::Unclear => emit(Medium, Kind::ValueUnclear),
        },
    }
    if let Some(option) = options.last(&["nr_inodes"]) {
        match amount(option.text(), false) {
            Amount::Zero => emit(Low, Kind::InodesUnlimited),
            Amount::Unclear => emit(Medium, Kind::ValueUnclear),
            Amount::AboveHalf | Amount::Limited => {}
        }
    }
}

/// Reads an octal value and reports one that is not understood.
fn octal(option: &Opt<'_>, emit: Emit<'_>) -> Option<u32> {
    let value = option.text().octal();
    if value.is_none() {
        emit(Medium, Kind::ValueUnclear);
    }
    value
}

fn memory_mode(options: Options<'_>, facts: &Facts, is_shared_by_default: bool, emit: Emit<'_>) {
    let mode = match options.last(&["mode"]) {
        Some(option) => match octal(&option, &mut *emit) {
            Some(mode) => mode,
            None => return,
        },
        None if is_shared_by_default => 0o1777,
        None => return,
    };
    if mode & 0o002 == 0 {
        return;
    }
    if mode & 0o1000 == 0 {
        emit(Medium, Kind::ModeOpen);
        return;
    }
    let severity = match facts.purpose {
        Place::SharedTemporary => return,
        Place::Root
        | Place::System
        | Place::Configuration
        | Place::Boot
        | Place::Runtime
        | Place::Devices => Medium,
        _ => Low,
    };
    emit(severity, Kind::ModeShared);
}

fn terminals(options: Options<'_>, emit: Emit<'_>) {
    let Some(mode) = options
        .last(&["mode"])
        .and_then(|option| octal(&option, &mut *emit))
    else {
        return;
    };
    if mode & 0o046 != 0 {
        emit(Medium, Kind::TerminalsOpen);
    } else if mode & 0o020 != 0 && !options.has(&["gid"]) {
        // The group is then that of the process that opens the terminal.
        emit(Low, Kind::TerminalsOpen);
    }
}

fn processes(options: Options<'_>, emit: Emit<'_>) {
    let is_hidden = match options.last(&["hidepid"]) {
        None => false,
        Some(option) => {
            let value = option.text();
            if value.is_any(&["1", "2", "4", "noaccess", "invisible", "ptraceable"]) {
                true
            } else if value.is_any(&["0", "off"]) {
                false
            } else {
                emit(Medium, Kind::ValueUnclear);
                return;
            }
        }
    };
    if !is_hidden {
        emit(Info, Kind::ProcessesVisible);
    } else if options.has(&["gid"]) {
        emit(Info, Kind::ProcessesVisibleToGroup);
    }
}

/// Whether the last option with this name names somebody other than root.
fn is_not_root(options: Options<'_>, name: &str) -> bool {
    options.last(&[name]).is_some_and(|option| {
        !option.text().is("root") && !option.text().is_all(|byte| byte == b'0')
    })
}

fn debug_rights(options: Options<'_>, open_to_all: Severity, emit: Emit<'_>) {
    let mode = options
        .last(&["mode"])
        .and_then(|option| octal(&option, &mut *emit))
        .unwrap_or(0o700);
    if mode & 0o007 != 0 {
        emit(open_to_all, Kind::DebugOpen);
    } else if is_not_root(options, "uid") || (mode & 0o070 != 0 && is_not_root(options, "gid")) {
        emit(Medium, Kind::DebugOpen);
    }
}

fn usb_rights(options: Options<'_>, names: &[&str], emit: Emit<'_>) {
    let mut is_open = false;
    for &name in names {
        if let Some(option) = options.last(&[name]) {
            is_open |= octal(&option, &mut *emit).is_some_and(|mode| mode & 0o002 != 0);
        }
    }
    if is_open {
        emit(Medium, Kind::UsbOpen);
    }
}

/// What the options say about one mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mask {
    Missing,
    /// Other users can write.
    Open,
    Closed,
    Unclear,
}

/// Judges `fmask` or `dmask` together with `umask`. If `umask` comes later, the
/// weaker of both counts, because the order is not described for all types.
fn mask(options: Options<'_>, name: &str) -> Mask {
    let read = |option: &Opt<'_>| match option.text().octal() {
        Some(mask) if mask & 0o002 == 0 => Mask::Open,
        Some(_) => Mask::Closed,
        None => Mask::Unclear,
    };
    let mut own = Mask::Missing;
    let mut general = Mask::Missing;
    for option in options.iter() {
        if option.name.is(name) {
            own = read(&option);
            general = Mask::Missing;
        } else if option.name.is("umask") {
            general = read(&option);
        }
    }
    match (own, general) {
        (Mask::Open, _) | (_, Mask::Open) => Mask::Open,
        (Mask::Unclear, _) | (_, Mask::Unclear) => Mask::Unclear,
        (Mask::Missing, other) | (other, _) => other,
    }
}

fn masks(options: Options<'_>, facts: &Facts, emit: Emit<'_>) {
    let both = [mask(options, "fmask"), mask(options, "dmask")];
    if both.contains(&Mask::Unclear) {
        emit(Medium, Kind::ValueUnclear);
    }
    if facts.is_read_only {
        return;
    }
    if both.contains(&Mask::Open) {
        emit(Medium, Kind::MaskOpen);
    } else if both.contains(&Mask::Missing) {
        emit(Low, Kind::MaskMissing);
    }
    let is_not_root = is_not_root(options, "uid") || is_not_root(options, "gid");
    if is_for_system(facts.purpose) && is_not_root {
        emit(Medium, Kind::OwnerNotRoot);
    }
}

const fn is_for_system(purpose: Place) -> bool {
    matches!(
        purpose,
        Place::Root | Place::System | Place::Configuration | Place::Boot
    )
}

fn integrity(entry: &Entry<'_>, facts: &Facts, emit: Emit<'_>) {
    let options = entry.options;
    if !options
        .iter()
        .any(|option| option.name.starts_with("verity."))
    {
        if facts.family != Family::Bind && is_device_mapper(entry.source) {
            emit(Info, Kind::DeviceMapper);
        }
        let has_key = options
            .last(&["auth_key"])
            .is_some_and(|option| option.has_text());
        if has_key {
            emit(Info, Kind::IntegrityStated);
        }
        return;
    }
    let has = |names: &[&str]| options.last(names).is_some_and(|option| option.has_text());
    let is_complete =
        has(&["verity.hashdevice"]) && has(&["verity.roothash", "verity.roothashfile"]);
    let is_known_to_reader = matches!(facts.reader, Reader::UtilLinux | Reader::Systemd);
    let mut is_ignored = false;
    if let Some(option) = options.last(&["verity.oncorruption"]) {
        is_ignored = option.text().is("ignore");
        if !option.text().is_any(&["ignore", "restart", "panic"]) {
            emit(Medium, Kind::ValueUnclear);
        }
    }
    if !is_complete || !is_known_to_reader {
        emit(Medium, Kind::VerityUncertain);
    }
    if is_ignored {
        let severity = if is_for_system(facts.purpose) {
            High
        } else {
            Medium
        };
        emit(severity, Kind::VerityIgnored);
    } else if is_complete && is_known_to_reader {
        emit(Info, Kind::IntegrityStated);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts() {
        for (value, expected) in [
            ("0", Amount::Zero),
            ("0%", Amount::Zero),
            ("64m", Amount::Limited),
            ("1048576", Amount::Limited),
            ("50%", Amount::Limited),
            ("51%", Amount::AboveHalf),
            ("99999999999999999999", Amount::Limited),
            ("", Amount::Unclear),
            ("m", Amount::Unclear),
            ("64mb", Amount::Unclear),
            ("-1", Amount::Unclear),
        ] {
            assert_eq!(amount(Text::new(value.as_bytes()), true), expected, "{value}");
        }
        assert_eq!(amount(Text::new(b"5%"), false), Amount::Unclear);
    }

    #[test]
    fn the_weaker_mask_counts() {
        for (options, expected) in [
            ("", Mask::Missing),
            ("dmask=0", Mask::Missing),
            ("umask=022", Mask::Closed),
            ("umask=0", Mask::Open),
            ("umask=0,fmask=133", Mask::Closed),
            ("fmask=133,umask=0", Mask::Open),
            ("fmask=0,umask=022", Mask::Open),
            ("fmask=0,fmask=022", Mask::Closed),
            ("fmask=x", Mask::Unclear),
        ] {
            assert_eq!(mask(Options::new(options.as_bytes()), "fmask"), expected, "{options}");
        }
    }
}
