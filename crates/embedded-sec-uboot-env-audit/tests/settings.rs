//! Findings from the context and from single settings.

mod common;

use common::*;
use embedded_sec_uboot_env_audit::{
    audit_text, BootDelay, Context, DeviceStage, FindingKind, Limit, LinuxAccess, Severity,
    UnresolvedReason,
};

#[test]
fn boot_delay_depends_on_the_context() {
    let text = b"bootdelay=0\n";
    let kind = FindingKind::AutobootInterruptible { seconds: 0 };
    let with = |context: Context| severity(&audit_text(text, &context), kind);
    assert_eq!(with(Context::new()), Some(Severity::Medium));
    assert_eq!(
        with(Context::new().with_keyed_autoboot(true)),
        Some(Severity::Low)
    );
    assert_eq!(
        with(Context::new().with_keyed_autoboot(false)),
        Some(Severity::High)
    );
    assert_eq!(
        with(Context::new().with_stage(DeviceStage::Development)),
        Some(Severity::Info)
    );
    assert_eq!(audit("bootdelay=0\n").boot_delay(), BootDelay::Seconds(0));
}

#[test]
fn boot_delay_values() {
    let report = audit("bootdelay=-1\n");
    assert_eq!(report.boot_delay(), BootDelay::NoAutoboot);
    assert!(has(&report, FindingKind::AutobootDisabled));

    let report = audit("bootdelay=-2\n");
    assert_eq!(report.boot_delay(), BootDelay::NoCheck);

    for text in ["bootdelay=-3\n", "bootdelay=3s\n", "bootdelay=\n", "bootdelay=0x3\n"] {
        let report = audit(text);
        assert_eq!(report.boot_delay(), BootDelay::Unknown, "{text}");
        assert!(has(&report, FindingKind::BootDelayUnclear), "{text}");
    }

    let report = audit("a=1\n");
    assert_eq!(report.boot_delay(), BootDelay::Unknown);
    assert!(has(&report, FindingKind::BootDelayMissing));

    // Which one counts is not known, so both are judged.
    let report = audit("bootdelay=-2\nbootdelay=5\n");
    assert_eq!(report.boot_delay(), BootDelay::Unknown);
    assert!(has(&report, FindingKind::NameDuplicated));
    assert!(has(&report, FindingKind::AutobootInterruptible { seconds: 5 }));
}

#[test]
fn device_tree_delay_replaces_the_variable() {
    let context = Context::new().with_device_tree_bootdelay(3);
    let report = audit_text(b"bootdelay=-2\n", &context);
    assert_eq!(report.boot_delay(), BootDelay::Seconds(3));
    let kind = FindingKind::AutobootInterruptible { seconds: 3 };
    assert!(find(&report, kind).unwrap().variable.is_none());
}

#[test]
fn image_checks() {
    for value in ["n", "no", "N", "0", "false", "off", "on", "enabled", "abc"] {
        let text = format!("verify={value}\n");
        let report = audit(&text);
        assert_eq!(
            severity(&report, FindingKind::ImageCheckOff),
            Some(Severity::High),
            "{value}"
        );
    }
    for value in ["", "${x}"] {
        let text = format!("verify={value}\n");
        let report = audit(&text);
        assert!(has(&report, FindingKind::ImageCheckUnclear), "{value}");
    }
    for text in ["verify=y\n", "verify=yes\n", "a=1\n"] {
        let report = audit(text);
        assert!(!has(&report, FindingKind::ImageCheckOff));
        assert!(!has(&report, FindingKind::ImageCheckUnclear));
    }
}

#[test]
fn single_settings() {
    let cases = [
        ("autostart=yes", FindingKind::AutostartEnabled, Severity::Medium),
        ("silent=1", FindingKind::ConsoleSilent, Severity::Info),
        (".flags=a:sw", FindingKind::AccessListStored, Severity::Medium),
        ("updatefile=u.itb", FindingKind::NetworkUpdateFile, Severity::High),
        ("bootstopkey=x", FindingKind::StopStringPlain, Severity::High),
        ("bootdelaykey=x", FindingKind::StopStringPlain, Severity::High),
        (
            "bootstopkeysha256=ab:cd",
            FindingKind::StopStringHashed { salted: true },
            Severity::Low,
        ),
        (
            "bootstopkeysha256=abcd",
            FindingKind::StopStringHashed { salted: false },
            Severity::Medium,
        ),
        ("serverip=192.0.2.1", FindingKind::NetworkSettings, Severity::Low),
        ("stdin=serial,usbkbd", FindingKind::UsbKeyboard, Severity::Medium),
        ("stdout=serial,nc", FindingKind::NetworkConsole, Severity::High),
        ("boot_targets=mmc0 pxe", FindingKind::NetworkTarget, Severity::High),
        ("boot_targets=mmc0 usb0", FindingKind::UsbTarget, Severity::High),
        (
            "boot_targets=mmc0 ${more}",
            FindingKind::Unresolved(UnresolvedReason::ValueFromVariable),
            Severity::Medium,
        ),
        ("wifi_psk=abc", FindingKind::SecretStored { bytes: 3 }, Severity::High),
        (
            // Split, so that secret scanners do not take this header line for a key.
            concat!("blob=-----BEGIN ", "PRIVATE KEY-----"),
            FindingKind::SecretStored { bytes: 27 },
            Severity::High,
        ),
    ];
    for (text, kind, expected) in cases {
        let report = audit(text);
        assert_eq!(severity(&report, kind), Some(expected), "{text}");
    }
}

#[test]
fn harmless_settings_have_no_finding_of_their_own() {
    let report = audit(
        "autostart=no\nstdin=serial\nstdout=serial,vidconsole\nboot_targets=mmc0 mmc1\n\
         arch=arm\nbootdelay=-2\nbootcmd=reset\nwifi_psk=\nupdatefile=\n",
    );
    assert_eq!(
        kinds(&report),
        [
            FindingKind::LinuxAccessUnknown,
            FindingKind::KernelArgumentsNotSeen
        ]
    );
}

#[test]
fn context_findings() {
    let with = |context: Context| kinds(&audit_text(b"a=1\n", &context));
    let access = |access| with(Context::new().with_linux_access(access));
    assert!(access(LinuxAccess::Unknown).contains(&FindingKind::LinuxAccessUnknown));
    assert!(access(LinuxAccess::ReadWrite).contains(&FindingKind::WritableFromLinux));
    for closed in [LinuxAccess::ReadOnly, LinuxAccess::Blocked] {
        let found = access(closed);
        assert!(!found.contains(&FindingKind::LinuxAccessUnknown));
        assert!(!found.contains(&FindingKind::WritableFromLinux));
    }
    assert!(with(Context::new().with_stored_environment_used(false))
        .contains(&FindingKind::StoredEnvironmentUnused));
    assert!(with(Context::new().with_writeable_list(true))
        .contains(&FindingKind::WriteableListEnforced));
}

#[test]
fn text_that_is_no_listing_is_not_fine() {
    for text in ["", "\n\n", "Permission denied\n", "Environment size: 0/8188 bytes\n"] {
        let report = audit(text);
        assert!(has(&report, FindingKind::NoVariables), "{text}");
        assert!(report.is_incomplete());
    }
}

#[test]
fn text_notes_become_findings() {
    let report = audit("Warning: Bad CRC, using default environment\na=1\n");
    assert!(has(&report, FindingKind::DefaultEnvironmentShown));
    let report = audit("a=1\nEnvironment size: 4/8188 bytes\nb=2\n");
    assert!(has(&report, FindingKind::TextNotRead { bytes: 4 }));
    let report = audit("my name=1\na=1\n");
    assert!(has(&report, FindingKind::TextLinesSkipped { lines: 1 }));
    let report = audit("a=1\n more\n");
    assert!(has(&report, FindingKind::ValueBoundaryGuessed));
}

#[test]
fn duplicate_check_has_a_limit() {
    let many = |count: usize| {
        let mut text = String::new();
        for index in 0..count {
            text += &format!("v{index}=1\n");
        }
        text
    };
    let limit = FindingKind::LimitReached(Limit::Duplicates);
    let text = many(512);
    assert!(!has(&audit(&text), limit));
    let text = many(513);
    assert!(has(&audit(&text), limit));
}

#[test]
fn backslashes_make_a_value_doubtful() {
    let report = audit("a=x\\;y\n");
    let found = find(&report, FindingKind::ValueEscaped).unwrap();
    assert_eq!(found.severity, Severity::Low);
    assert_eq!(found.variable.unwrap().as_bytes(), Some(&b"a"[..]));
    assert!(found.kind.is_unknown());
    assert!(!has(&audit("a=x;y\n"), FindingKind::ValueEscaped));
}
