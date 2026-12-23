//! Boot loaders, status and slots.

mod common;

use common::{at, found_after, found_at};
use embedded_sec_rauc_config_audit::{audit_config, FindingKind, Findings};

#[test]
fn boot_loaders() {
    assert_eq!(
        found_at(&[(3, "bootloader=noop")]),
        "medium BOOTLOADER-NOOP 3"
    );
    let custom = (3, "bootloader=custom");
    assert_eq!(
        found_at(&[custom]),
        "low BOOTLOADER-CUSTOM 3, high KEY-MISSING 3"
    );
    let handler = "[handlers]\nbootloader-custom-backend=/usr/lib/rauc/backend";
    assert_eq!(
        found_at(&[custom, (22, handler)]),
        "low BOOTLOADER-CUSTOM 3, info HANDLER 23"
    );
    assert_eq!(
        found_at(&[(3, "bootloader=efi"), (7, "efi-use-bootnext=false")]),
        "low BOOTNEXT-OFF 7"
    );
}

#[test]
fn keys_for_other_boot_loaders() {
    for line in [
        "barebox-statename=state",
        "grubenv=/boot/grub/grubenv",
        "efi-use-bootnext=true",
    ] {
        assert_eq!(found_at(&[(7, line)]), "high KEY-NOT-ALLOWED 7", "{line}");
    }
    let grub = (3, "bootloader=grub");
    assert_eq!(found_at(&[(7, "boot-attempts=3")]), "");
    assert_eq!(
        found_at(&[grub, (7, "boot-attempts=3")]),
        "high KEY-NOT-ALLOWED 7"
    );
    assert_eq!(found_at(&[grub, (7, "boot-attempts=0")]), "");
}

#[test]
fn system_settings() {
    assert_eq!(
        found_at(&[(7, "activate-installed=false")]),
        "info ACTIVATION-MANUAL 7"
    );
    assert_eq!(
        found_at(&[(7, "prevent-late-fallback=true")]),
        "info NO-LATE-FALLBACK 7"
    );
    assert_eq!(found_at(&[(7, "variant-dtb=true")]), "");
    assert_eq!(
        found_at(&[(7, "variant-dtb=true\nvariant-name=v2")]),
        "high VARIANT-CONFLICT 8"
    );
    assert_eq!(
        found_at(&[(7, "variant-dtb=false\nvariant-name=v2")]),
        ""
    );
}

#[test]
fn status() {
    assert_eq!(found_at(&[(5, "")]), "low STATUS-PER-SLOT 0");
    assert_eq!(
        found_at(&[(5, "statusfile=per-slot")]),
        "low STATUS-PER-SLOT 5"
    );
    assert_eq!(found_at(&[(5, "statusfile=/data/central.raucs")]), "");
    assert_eq!(
        found_at(&[(7, "statusfile=per-slot")]),
        "high STATUS-CONFLICT 7"
    );
}

#[test]
fn boot_names() {
    assert_eq!(found_at(&[(21, "")]), "medium ONE-BOOT-SLOT 13");
    assert_eq!(
        found_at(&[(16, ""), (21, "")]),
        "medium NO-BOOTNAME 0"
    );
    // `noop` needs none.
    assert_eq!(
        found_at(&[(3, "bootloader=noop"), (16, ""), (21, "")]),
        "medium BOOTLOADER-NOOP 3"
    );
    assert_eq!(
        found_at(&[(21, "bootname=A")]),
        "high BOOTNAME-REPEATED 21"
    );
    assert_eq!(
        found_at(&[(18, "[slot.rescue.0]")]),
        "info ONE-SLOT-IN-CLASS 13, info ONE-SLOT-IN-CLASS 18"
    );
    assert_eq!(
        found_at(&[(18, "[slot.rescue.0]"), (22, "readonly=true")]),
        "info ONE-SLOT-IN-CLASS 13"
    );
    // The second slot of the class is written, but never started.
    let rescue = "[slot.rescue.0]\ndevice=/dev/mmcblk0p4\nbootname=R";
    assert_eq!(
        found_at(&[(21, ""), (22, rescue)]),
        "medium ONE-SLOT-IN-CLASS 13, info ONE-SLOT-IN-CLASS 22"
    );
}

#[test]
fn devices() {
    assert_eq!(found_at(&[(19, "")]), "high KEY-MISSING 18");
    assert_eq!(
        found_at(&[(19, "device=/dev/mmcblk0p2")]),
        "high DEVICE-REPEATED 19"
    );
}

#[test]
fn slots_without_a_copy() {
    let slot = "[slot.data.0]\ndevice=/dev/mmcblk0p9";
    assert_eq!(found_after(slot), "medium WRITTEN-IN-PLACE 22");
    assert_eq!(found_after(&format!("{slot}\nreadonly=true")), "");
    assert_eq!(found_after(&format!("{slot}\ntype=boot-emmc")), "");
}

#[test]
fn children() {
    let first = "[slot.appfs.0]\ndevice=/dev/sda1\nparent=rootfs.0";
    assert_eq!(found_after(first), "medium CHILD-MISSING 22");
    assert_eq!(
        found_after(&format!(
            "{first}\n[slot.appfs.1]\ndevice=/dev/sda2\nparent=rootfs.1"
        )),
        ""
    );
    assert_eq!(
        found_after(&format!(
            "{first}\n[slot.appfs.1]\ndevice=/dev/sda2\nparent=rootfs.0"
        )),
        "medium CHILD-MISSING 22, medium CHILD-AMBIGUOUS 25"
    );
    // A child of a child belongs to the slot at the top.
    assert_eq!(
        found_after(&format!("{first}\n[slot.x.0]\ndevice=/dev/sda2\nparent=appfs.0")),
        "medium CHILD-MISSING 22, medium CHILD-MISSING 25"
    );
    assert_eq!(
        found_after(&format!("{first}\nbootname=C")),
        "high CHILD-BOOTNAME 25, medium CHILD-MISSING 22"
    );
}

#[test]
fn parents() {
    let slot = "[slot.a.0]\ndevice=/dev/sda1\nparent=";
    assert_eq!(
        found_after(&format!("{slot}rootfs.9")),
        "high PARENT-MISSING 24"
    );
    assert_eq!(found_after(&format!("{slot}a.0")), "high PARENT-LOOP 24");

    let lines = format!("{slot}b.0\n[slot.b.0]\ndevice=/dev/sda2\nparent=a.0");
    assert_eq!(found_after(&lines), "high PARENT-LOOP 24");
    let text = at(&[(22, lines.as_str())]);
    let findings: Findings<8> = audit_config(text.as_bytes(), None);
    let parent_loop = findings
        .iter()
        .find(|finding| finding.kind == FindingKind::ParentLoop);
    assert_eq!(parent_loop.map(|finding| finding.count), Some(2));
}

#[test]
fn slot_types() {
    let slot = "[slot.boot.0]\ndevice=/dev/mmcblk1";
    assert_eq!(
        found_after(&format!("{slot}\ntype=boot-mbr-switch")),
        "high KEY-MISSING 22, high KEY-MISSING 22"
    );
    assert_eq!(
        found_after(&format!(
            "{slot}\ntype=boot-mbr-switch\nregion-start=4M\nregion-size=100M"
        )),
        ""
    );
    assert_eq!(
        found_after(&format!("{slot}boot0\ntype=boot-emmc\nsize-limit=4M")),
        "high VALUE-INVALID 23"
    );
    for line in ["region-start=0", "region-size=4M", "size-limit=4M"] {
        assert_eq!(found_at(&[(17, line)]), "high KEY-NOT-ALLOWED 17", "{line}");
    }
}

#[test]
fn slot_settings() {
    assert_eq!(
        found_at(&[(17, "allow-mounted=true")]),
        "low MOUNTED-WRITE 17"
    );
    for line in ["install-same=false", "ignore-checksum=false"] {
        assert_eq!(found_at(&[(17, line)]), "info SAME-IMAGE-SKIPPED 17", "{line}");
    }
    assert_eq!(
        found_at(&[(17, "ignore-checksum=false\ninstall-same=true")]),
        ""
    );
}
