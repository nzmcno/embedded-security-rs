//! Findings about slots: is there a way back after a failed update?

use crate::document::{Document, Named, Report, Settings, State, MAX_GROUPS};
use crate::finding::{Finding, FindingKind, Severity};
use crate::key::{Key, Section};
use crate::text::Value;

/// How a slot is written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The device is overwritten.
    Whole,
    /// One of the two boot partitions of an eMMC, which are then switched.
    BootEmmc,
    /// A region of a disk with a second copy beside it.
    Region,
}

#[derive(Clone, Copy)]
struct Slot<'a> {
    line: u32,
    /// Class and index, such as `rootfs.0`.
    name: &'a [u8],
    class: &'a [u8],
    /// `None` if the type is not valid.
    kind: Option<Kind>,
    device: State<Value<'a>>,
    bootname: State<Value<'a>>,
    parent: State<Value<'a>>,
    is_readonly: bool,
}

/// The slots, without gaps.
type Slots<'a> = [Option<Slot<'a>>; MAX_GROUPS];

/// The second part of a group name, such as `rootfs` for `slot.rootfs.0`.
pub(crate) fn class_of(name: &[u8]) -> &[u8] {
    name.split(|byte| *byte == b'.').nth(1).unwrap_or_default()
}

/// `needs_bootname` is `false` if the boot loader does not switch slots or is
/// unknown.
pub(crate) fn audit(document: &Document<'_>, needs_bootname: bool, report: &mut Report<'_>) {
    let mut slots: Slots<'_> = [None; MAX_GROUPS];
    for (place, group) in slots.iter_mut().zip(document.named(Section::Slot)) {
        *place = Some(read(group, report));
    }
    if slots.iter().flatten().next().is_none() {
        report(Finding::new(Severity::Low, FindingKind::NoSlots, 0));
        return;
    }
    let roots = find_roots(&slots, report);
    bootnames(&slots, needs_bootname, report);
    single_slots(&slots, report);
    children(&slots, &roots, report);
    devices(&slots, report);
}

/// Evaluates what a slot says about itself.
fn read<'a>(group: &Named<'a>, report: &mut Report<'_>) -> Slot<'a> {
    let mut invalid = |key, line| {
        report(Finding::new(Severity::High, FindingKind::ValueInvalid(key), line));
    };
    let kind = match group.text(Key::SlotType) {
        State::Missing => Some(Kind::Whole),
        State::Invalid => None,
        State::Set(line, value) => {
            let kind = kind_of(value);
            if kind.is_none() {
                invalid(Key::SlotType, line);
            }
            kind
        }
    };
    let device = group.text(Key::SlotDevice);
    if let (Some(Kind::BootEmmc), State::Set(line, value)) = (kind, device) {
        if value.0.ends_with(b"boot0") || value.0.ends_with(b"boot1") {
            invalid(Key::SlotDevice, line);
        }
    }
    let bootname = group.text(Key::SlotBootname);
    if let State::Set(line, value) = bootname {
        if value.unescaped().any(|byte| matches!(byte, b' ' | b'\t')) {
            invalid(Key::SlotBootname, line);
        }
    }

    group.require(Key::SlotDevice, group.line, report);
    let type_line = group.text(Key::SlotType).line();
    for key in [Key::SlotRegionStart, Key::SlotRegionSize] {
        match kind {
            Some(Kind::Region) => group.require(key, group.line, report),
            Some(_) => group.refuse(key, type_line, report),
            None => {}
        }
    }
    if matches!(kind, Some(Kind::Whole | Kind::Region)) {
        group.refuse(Key::SlotSizeLimit, type_line, report);
    }
    if let State::Set(line, true) = group.flag(Key::SlotAllowMounted) {
        report(Finding::new(Severity::Low, FindingKind::MountedWriteAllowed, line));
    }
    // The first of these that is there counts. The others are older names.
    let install_same = [
        Key::SlotInstallSame,
        Key::SlotForceInstallSame,
        Key::SlotIgnoreChecksum,
    ]
    .into_iter()
    .map(|key| group.flag(key))
    .find(|state| !state.is_missing());
    if let Some(State::Set(line, false)) = install_same {
        report(Finding::new(Severity::Info, FindingKind::SameImageSkipped, line));
    }

    Slot {
        line: group.line,
        name: group.name.strip_prefix(b"slot.").unwrap_or(group.name),
        class: class_of(group.name),
        kind,
        device,
        bootname,
        parent: group.text(Key::SlotParent),
        is_readonly: group.flag(Key::SlotReadonly).value() == Some(true),
    }
}

fn kind_of(value: Value<'_>) -> Option<Kind> {
    if value.is_one_of(&["raw", "ext4", "ubifs", "ubivol", "nand", "nor", "vfat"]) {
        Some(Kind::Whole)
    } else if value.is("boot-emmc") {
        Some(Kind::BootEmmc)
    } else if value.is_one_of(&["boot-mbr-switch", "boot-gpt-switch", "boot-raw-fallback"]) {
        Some(Kind::Region)
    } else {
        None
    }
}

/// Place of the topmost slot above each slot, or of the slot itself. `None` if
/// there is no such slot.
fn find_roots(slots: &Slots<'_>, report: &mut Report<'_>) -> [Option<usize>; MAX_GROUPS] {
    // `Some(own place)` if a slot has no parent.
    let mut parents = [None; MAX_GROUPS];
    for ((index, slot), parent) in slots.iter().flatten().enumerate().zip(&mut parents) {
        *parent = match slot.parent {
            State::Missing => Some(index),
            State::Invalid => None,
            State::Set(line, name) => {
                let found = slots
                    .iter()
                    .flatten()
                    .position(|other| name.unescaped().eq(other.name.iter().copied()));
                if found.is_none() {
                    report(Finding::new(Severity::High, FindingKind::ParentMissing, line));
                }
                if let State::Set(bootname, _) = slot.bootname {
                    let kind = FindingKind::ChildWithBootname;
                    let finding = Finding::new(Severity::High, kind, bootname);
                    report(finding.related_to(line));
                }
                // A slot that names itself must not look like one without a parent.
                if found == Some(index) {
                    report(Finding::new(Severity::High, FindingKind::ParentLoop, line));
                    None
                } else {
                    found
                }
            }
        };
    }

    let mut roots = [None; MAX_GROUPS];
    let mut loop_line = 0;
    let mut loop_count: u32 = 0;
    for ((start, slot), root) in slots.iter().flatten().enumerate().zip(&mut roots) {
        let mut place = start;
        // A path without a loop visits each slot at most once.
        for _ in 0..=MAX_GROUPS {
            match parents.get(place).copied().flatten() {
                Some(parent) if parent == place => {
                    *root = Some(place);
                    break;
                }
                Some(parent) => place = parent,
                None => break,
            }
        }
        let is_loop = root.is_none() && parents.get(place).copied().flatten().is_some();
        if is_loop {
            if loop_count == 0 {
                loop_line = slot.parent.line();
            }
            loop_count = loop_count.saturating_add(1);
        }
    }
    if loop_count > 0 {
        let finding = Finding::new(Severity::High, FindingKind::ParentLoop, loop_line);
        report(finding.counted(loop_count));
    }
    roots
}

fn bootnames(slots: &Slots<'_>, needs_bootname: bool, report: &mut Report<'_>) {
    let named = || {
        slots.iter().flatten().filter_map(|slot| {
            let State::Set(line, value) = slot.bootname else {
                return None;
            };
            Some((line, value))
        })
    };
    for (index, (line, value)) in named().enumerate() {
        let first = named()
            .take(index)
            .find(|(_, other)| other.is_same_as(value));
        if let Some((first, _)) = first {
            let finding = Finding::new(Severity::High, FindingKind::BootnameRepeated, line);
            report(finding.related_to(first));
        }
    }

    if !needs_bootname {
        return;
    }
    let mut bootable = slots.iter().flatten().filter(|slot| is_bootable(slot));
    let Some(first) = bootable.next() else {
        report(Finding::new(Severity::Medium, FindingKind::NoBootname, 0));
        return;
    };
    if bootable.next().is_none() {
        report(Finding::new(Severity::Medium, FindingKind::OneBootSlot, first.line));
        return;
    }
    for slot in slots.iter().flatten() {
        if !is_bootable(slot) || slot.is_readonly {
            continue;
        }
        let same_class = slots.iter().flatten().filter(|other| other.class == slot.class);
        if same_class.filter(|other| is_bootable(other)).count() > 1 {
            continue;
        }
        let severity = if is_alone(slots, slot) {
            Severity::Info
        } else {
            // RAUC may write an update to a slot that is never started.
            Severity::Medium
        };
        report(Finding::new(severity, FindingKind::OneSlotInClass, slot.line));
    }
}

/// RAUC refuses a boot name of a slot that has a parent.
fn is_bootable(slot: &Slot<'_>) -> bool {
    slot.parent.is_missing() && !slot.bootname.is_missing()
}

fn is_alone(slots: &Slots<'_>, slot: &Slot<'_>) -> bool {
    let members = slots.iter().flatten().filter(|other| other.class == slot.class);
    members.count() == 1
}

/// Slots that are neither started nor belong to a slot that is.
fn single_slots(slots: &Slots<'_>, report: &mut Report<'_>) {
    for slot in slots.iter().flatten() {
        let is_written_in_place = slot.parent.is_missing()
            && slot.bootname.is_missing()
            && !slot.is_readonly
            && slot.kind == Some(Kind::Whole)
            && is_alone(slots, slot);
        if is_written_in_place {
            report(Finding::new(Severity::Medium, FindingKind::WrittenInPlace, slot.line));
        }
    }
}

/// Each slot of a class should have the same classes of children.
fn children(slots: &Slots<'_>, roots: &[Option<usize>; MAX_GROUPS], report: &mut Report<'_>) {
    // Place, class and root of each slot that has a parent.
    let children = || {
        slots
            .iter()
            .flatten()
            .zip(roots)
            .enumerate()
            .filter_map(|(index, (slot, root))| {
                let root = root.filter(|root| *root != index)?;
                Some((index, slot, root))
            })
    };
    for (index, slot, root) in children() {
        let mut earlier = children().take_while(|(other, _, _)| *other < index);
        if let Some((_, twin, _)) =
            earlier.find(|(_, other, above)| other.class == slot.class && *above == root)
        {
            let finding = Finding::new(Severity::Medium, FindingKind::ChildAmbiguous, slot.line);
            report(finding.related_to(twin.line));
        }

        // Once for each class of children is enough.
        let is_first = children()
            .take_while(|(other, _, _)| *other < index)
            .all(|(_, other, _)| other.class != slot.class);
        let Some(top) = slots.get(root).and_then(Option::as_ref) else {
            continue;
        };
        let missing = slots.iter().flatten().zip(roots).enumerate().find(
            |(place, (other, other_root))| {
                other.class == top.class
                    && !other.is_readonly
                    && **other_root == Some(*place)
                    && !children().any(|(_, child, above)| {
                        child.class == slot.class && above == *place
                    })
            },
        );
        if let (true, Some((_, (other, _)))) = (is_first, missing) {
            let finding = Finding::new(Severity::Medium, FindingKind::ChildMissing, slot.line);
            report(finding.related_to(other.line));
        }
    }
}

fn devices(slots: &Slots<'_>, report: &mut Report<'_>) {
    // The other types name a disk of which each slot uses a part.
    let whole = || {
        slots
            .iter()
            .flatten()
            .filter(|slot| slot.kind == Some(Kind::Whole))
            .filter_map(|slot| Some((slot.device.line(), slot.device.value()?)))
    };
    for (index, (line, device)) in whole().enumerate() {
        let first = whole()
            .take(index)
            .find(|(_, other)| other.is_same_as(device));
        if let Some((first, _)) = first {
            let finding = Finding::new(Severity::High, FindingKind::DeviceRepeated, line);
            report(finding.related_to(first));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        assert_eq!(class_of(b"slot.rootfs.0"), b"rootfs");
        assert_eq!(class_of(b"slot.."), b"");
        assert_eq!(class_of(b"slot"), b"");
    }

    #[test]
    fn types() {
        let kind = |name: &str| kind_of(Value(name.as_bytes()));
        assert!(kind("ext4") == Some(Kind::Whole));
        assert!(kind("boot-emmc") == Some(Kind::BootEmmc));
        assert!(kind("boot-gpt-switch") == Some(Kind::Region));
        // Documented, but the type list of 1.15.2 does not have it.
        assert!(kind("jffs2").is_none());
        assert!(kind("EXT4").is_none());
    }
}
