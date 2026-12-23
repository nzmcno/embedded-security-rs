//! Binary form: CRC, layouts, two copies, framing.

mod common;

use common::*;
use embedded_sec_uboot_env_audit::{
    audit_image, crc32, inspect_image, BootDelay, ByteOrder, Context, CopyIndex, CopyState, Error,
    FindingKind, FlagScheme, Layout, LinuxAccess, Selection,
};

#[test]
fn valid_block_with_stated_layout() {
    let data = block(&["bootcmd=reset", "bootdelay=-2"]);
    let image = inspect_image(&data, None, &single()).unwrap();
    assert_eq!(image.selection(), Selection::First);
    assert_eq!(image.first().state(), CopyState::Valid);
    assert_eq!(image.first().flag(), None);
    let report = audit_image(&image, &Context::new());
    assert_eq!(report.variables(), 2);
    assert_eq!(report.boot_delay(), BootDelay::NoCheck);
    assert_eq!(
        kinds(&report),
        [
            FindingKind::LinuxAccessUnknown,
            FindingKind::KernelArgumentsNotSeen
        ]
    );
}

#[test]
fn damage_anywhere_is_reported_and_nothing_is_audited() {
    let good = block(&["bootcmd=dhcp"]);
    for at in [0, 3, 4, 10, SIZE - 1] {
        let mut data = good.clone();
        data[at] ^= 0x01;
        let image = inspect_image(&data, None, &single()).unwrap();
        assert_eq!(image.first().state(), CopyState::CrcMismatch, "{at}");
        assert!(image.first().variables().is_none());
        assert_eq!(image.selection(), Selection::BuiltInDefault);
        let report = audit_image(&image, &Context::new());
        assert!(has(&report, FindingKind::CrcMismatch));
        assert!(has(&report, FindingKind::BuiltInDefaultUsed));
        assert!(!has(&report, FindingKind::NetworkLoad("dhcp")));
        assert_eq!(report.variables(), 0);
        assert_eq!(report.boot_delay(), BootDelay::Unknown);
        assert!(report.is_incomplete());
    }
}

#[test]
fn unknown_layout_is_detected_and_said() {
    let mut data = block(&["a=1"]);
    data.extend([0xA5u8; 100]);
    let image = inspect_image(&data, None, &Layout::new()).unwrap();
    let fit = image.first().fit().unwrap();
    assert_eq!(fit.size, SIZE);
    assert!(!fit.redundant);
    assert_eq!(fit.byte_order, ByteOrder::Little);
    let report = audit_image(&image, &Context::new());
    assert!(has(&report, FindingKind::LayoutDetected(fit)));
    assert!(has(
        &report,
        FindingKind::InputBeyondEnvironment { bytes: 100 }
    ));

    // Nothing fits: damage or no environment, which cannot be told apart.
    let noise = [0x5A; SIZE];
    let image = inspect_image(&noise, None, &Layout::new()).unwrap();
    assert_eq!(image.first().state(), CopyState::NotVerified);
    assert_eq!(image.selection(), Selection::Unknown);
    let report = audit_image(&image, &Context::new());
    assert!(has(&report, FindingKind::NotVerified));
    assert!(report.is_incomplete());
}

#[test]
fn wrong_statement_names_what_fits() {
    let mut data = block(&["a=1"]);
    data.resize(2 * SIZE, 0xFF);
    let layout = Layout::new().with_size(2 * SIZE).with_redundant(false);
    let image = inspect_image(&data, None, &layout).unwrap();
    assert_eq!(image.first().state(), CopyState::CrcMismatch);
    let fit = image.first().fit().unwrap();
    assert_eq!(fit.size, SIZE);
    let report = audit_image(&image, &Context::new());
    assert!(has(&report, FindingKind::OtherLayoutFits(fit)));

    // Stated as redundant, but the block has no flag byte.
    let data = block(&["a=1"]);
    let image = inspect_image(&data, None, &redundant()).unwrap();
    assert_eq!(image.first().state(), CopyState::CrcMismatch);
    assert!(image.first().fit().is_some_and(|fit| !fit.redundant));
}

#[test]
fn big_endian_crc() {
    let mut data = block(&["a=1"]);
    data[..4].reverse();
    let image = inspect_image(&data, None, &single()).unwrap();
    let fit = image.first().fit().unwrap();
    assert_eq!(image.first().state(), CopyState::Valid);
    assert_eq!(fit.byte_order, ByteOrder::Big);
    let report = audit_image(&image, &Context::new());
    assert!(has(&report, FindingKind::LayoutDetected(fit)));

    let layout = single().with_byte_order(ByteOrder::Big);
    let image = inspect_image(&data, None, &layout).unwrap();
    let report = audit_image(&image, &Context::new());
    assert!(!has(&report, FindingKind::LayoutDetected(fit)));

    let layout = single().with_byte_order(ByteOrder::Little);
    let image = inspect_image(&data, None, &layout).unwrap();
    assert_eq!(image.first().state(), CopyState::CrcMismatch);
}

#[test]
fn flags_select_the_copy() {
    let net = ["bootcmd=dhcp", "bootdelay=1"];
    let usb = ["bootcmd=usbboot", "bootdelay=2"];
    let dhcp = FindingKind::NetworkLoad("dhcp");
    let usbboot = FindingKind::UsbLoad("usbboot");

    let (first, second) = (redundant_block(6, &net), redundant_block(5, &usb));
    let image = inspect_image(&first, Some(&second), &redundant()).unwrap();
    assert_eq!(image.selection(), Selection::First);
    assert_eq!(image.first().flag(), Some(6));
    let report = audit_image(&image, &Context::new());
    assert!(has(&report, dhcp) && !has(&report, usbboot));
    let other = find(&report, FindingKind::OtherCopyNotAudited).unwrap();
    assert_eq!(other.copy, Some(CopyIndex::Second));

    let image = inspect_image(&second, Some(&first), &redundant()).unwrap();
    assert_eq!(image.selection(), Selection::Second);
    let report = audit_image(&image, &Context::new());
    assert_eq!(find(&report, dhcp).unwrap().copy, Some(CopyIndex::Second));
    assert!(!has(&report, usbboot));

    // Equal flags: both are audited, and the delay is not known.
    let twin = redundant_block(6, &usb);
    let image = inspect_image(&first, Some(&twin), &redundant()).unwrap();
    assert_eq!(image.selection(), Selection::Undecided);
    let report = audit_image(&image, &Context::new());
    assert!(has(&report, FindingKind::SelectionUndecided));
    assert!(has(&report, dhcp) && has(&report, usbboot));
    assert_eq!(report.variables(), 4);
    assert_eq!(report.boot_delay(), BootDelay::Unknown);
}

#[test]
fn flag_scheme_matters_for_255() {
    let (old, new) = (redundant_block(255, &["a=1"]), redundant_block(0, &["b=2"]));
    let image = inspect_image(&old, Some(&new), &redundant()).unwrap();
    assert_eq!(image.selection(), Selection::Undecided);
    let layout = redundant().with_flag_scheme(FlagScheme::Counter);
    let image = inspect_image(&old, Some(&new), &layout).unwrap();
    assert_eq!(image.selection(), Selection::Second);
}

#[test]
fn broken_and_blank_copies() {
    let good = redundant_block(1, &["bootcmd=dhcp"]);
    let mut broken = redundant_block(9, &["bootcmd=usbboot"]);
    broken[20] ^= 0xFF;
    let blank = [0xFF; SIZE];

    let image = inspect_image(&good, Some(&broken), &redundant()).unwrap();
    assert_eq!(image.selection(), Selection::First);
    let report = audit_image(&image, &Context::new());
    let finding = find(&report, FindingKind::CrcMismatch).unwrap();
    assert_eq!(finding.copy, Some(CopyIndex::Second));
    assert!(has(&report, FindingKind::NetworkLoad("dhcp")));

    let image = inspect_image(&blank, Some(&good), &redundant()).unwrap();
    assert_eq!(image.selection(), Selection::Second);
    let report = audit_image(&image, &Context::new());
    let finding = find(&report, FindingKind::CopyBlank).unwrap();
    assert_eq!(finding.copy, Some(CopyIndex::First));

    let image = inspect_image(&broken, Some(&blank), &redundant()).unwrap();
    assert_eq!(image.selection(), Selection::BuiltInDefault);
    let report = audit_image(&image, &Context::new());
    assert!(has(&report, FindingKind::BuiltInDefaultUsed));
}

#[test]
fn one_copy_of_two_is_not_enough() {
    let data = redundant_block(1, &["a=1"]);
    for layout in [Layout::new(), redundant()] {
        let image = inspect_image(&data, None, &layout).unwrap();
        assert_eq!(image.selection(), Selection::Unknown);
        let report = audit_image(&image, &Context::new());
        assert!(has(&report, FindingKind::SecondCopyMissing));
        assert_eq!(report.variables(), 1);
    }
}

#[test]
fn contradictions_are_errors() {
    let data = block(&["a=1"]);
    for len in 0..SIZE {
        assert_eq!(
            inspect_image(&data[..len], None, &single()).unwrap_err(),
            Error::Truncated {
                needed: SIZE,
                actual: len
            }
        );
    }
    assert_eq!(
        inspect_image(&data[..7], None, &Layout::new()).unwrap_err(),
        Error::Truncated {
            needed: 8,
            actual: 7
        }
    );
    assert_eq!(
        inspect_image(&data, None, &Layout::new().with_size(7)).unwrap_err(),
        Error::SizeTooSmall {
            size: 7,
            minimum: 8
        }
    );
    assert_eq!(
        inspect_image(&data, Some(&data), &single()).unwrap_err(),
        Error::LayoutConflict
    );
}

#[test]
fn end_marker_and_old_data() {
    // 4 bytes CRC and 12 bytes that fill the block.
    let data = raw_block(None, b"a=1234567890", 16);
    let layout = Layout::new().with_size(16).with_redundant(false);
    let image = inspect_image(&data, None, &layout).unwrap();
    let report = audit_image(&image, &Context::new());
    assert!(has(&report, FindingKind::EndMarkerMissing));
    assert_eq!(report.variables(), 1);

    // Behind the marker: 512 - 4 (CRC) - 5 ("a=1", NUL, NUL) bytes.
    let data = raw_block(None, b"a=1\0\0old=1\0", SIZE);
    let image = inspect_image(&data, None, &single()).unwrap();
    let report = audit_image(&image, &Context::new());
    assert!(has(&report, FindingKind::ResidualData { bytes: 503 }));
    assert_eq!(report.variables(), 1);
}

#[test]
fn odd_entries() {
    let data = block(&["noequals", "=x", "odd name=1", "a=1", "a=2"]);
    let image = inspect_image(&data, None, &single()).unwrap();
    let report = audit_image(&image, &Context::new());
    assert!(has(&report, FindingKind::EntryMalformed { bytes: 8 }));
    assert!(has(&report, FindingKind::EntryMalformed { bytes: 2 }));
    let odd = find(&report, FindingKind::NameUnusual).unwrap();
    assert_eq!(odd.variable.unwrap().as_bytes(), Some(&b"odd name"[..]));
    let twice = find(&report, FindingKind::NameDuplicated).unwrap();
    assert_eq!(twice.variable.unwrap().as_bytes(), Some(&b"a"[..]));
    assert_eq!(report.variables(), 3);
}

#[test]
fn empty_environment_is_not_fine() {
    let data = raw_block(None, &[0; SIZE - 4], SIZE);
    assert_ne!(crc32(&[0; SIZE - 4]), 0, "the block would count as blank");
    let image = inspect_image(&data, None, &single()).unwrap();
    let report = audit_image(&image, &Context::new());
    assert!(has(&report, FindingKind::NoVariables));
    assert!(report.is_incomplete());
}

#[test]
fn copies_with_different_layouts() {
    let first = redundant_block(2, &["a=1"]);
    let mut second = redundant_block(1, &["a=1"]);
    second[..4].reverse();
    let image = inspect_image(&first, Some(&second), &redundant()).unwrap();
    let report = audit_image(&image, &Context::new());
    assert!(has(&report, FindingKind::CopiesDiffer));
}

#[test]
fn single_copy_that_cannot_be_audited_is_not_fine() {
    let context = Context::new().with_linux_access(LinuxAccess::Blocked);
    let blank = [0xFF; SIZE];
    let image = inspect_image(&blank, None, &Layout::new()).unwrap();
    assert_eq!(image.selection(), Selection::Unknown);
    let report = audit_image(&image, &context);
    assert_eq!(
        kinds(&report),
        [FindingKind::CopyBlank, FindingKind::NoVariables]
    );
    assert!(report.is_incomplete());

    // Stated as not redundant, it is known what the loader does.
    let image = inspect_image(&blank, None, &single()).unwrap();
    let report = audit_image(&image, &context);
    assert_eq!(
        kinds(&report),
        [FindingKind::CopyBlank, FindingKind::BuiltInDefaultUsed]
    );
}

#[test]
fn blanks_before_a_name_do_not_hide_it() {
    let data = block(&[" verify=n"]);
    let image = inspect_image(&data, None, &single()).unwrap();
    let report = audit_image(&image, &Context::new());
    assert!(has(&report, FindingKind::ImageCheckOff));
}
