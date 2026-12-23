//! Boot commands: every class of command, how it is reached, and what stays unknown.

mod common;

use common::*;
use embedded_sec_uboot_env_audit::{
    audit_text, Context, FindingKind, Limit, Reach, Severity, UnresolvedReason,
};

const DHCP: FindingKind = FindingKind::NetworkLoad("dhcp");

fn unresolved(reason: UnresolvedReason) -> FindingKind {
    FindingKind::Unresolved(reason)
}

fn reach(text: &str, kind: FindingKind) -> Option<Reach> {
    find(&audit(text), kind).and_then(|found| found.reach)
}

#[test]
fn commands_and_their_findings() {
    use FindingKind as K;
    use Severity::{High, Info, Low, Medium};
    use UnresolvedReason as U;
    let cases = [
        ("tftpboot 0x1 a", K::NetworkLoad("tftpboot"), High),
        ("tftp 0x1 a", K::NetworkLoad("tftp"), High),
        ("dhc", DHCP, High),
        ("'dh''cp'", DHCP, High),
        ("\\dhcp", DHCP, High),
        ("time dhcp", DHCP, High),
        ("pxe get", K::NetworkLoad("pxe"), High),
        ("pxe boot", K::ExternalBootConfiguration("pxe"), High),
        ("usb start; usb read 0x1 0 1", K::UsbLoad("usb"), High),
        ("load usb 0:1 0x1 f", K::UsbLoad("load"), High),
        ("fatload mmc 0:1 0x1 f", K::MmcLoad("fatload"), Info),
        ("loady 0x1", K::SerialLoad("loady"), High),
        ("ums 0 mmc 0", K::DeviceMode("ums"), High),
        ("source 0x1", K::ExternalScript("source"), High),
        ("bootz 0x1", K::UnsignedFormat("bootz"), Medium),
        ("bootefi 0x1", K::EfiBoot, Low),
        ("bootflow scan -lb", K::StandardBootScan, Medium),
        ("bootmenu 10", K::MenuShown("bootmenu"), Medium),
        (
            "sysboot mmc 0:1 any 0x1 e.conf",
            K::ExternalBootConfiguration("sysboot"),
            Medium,
        ),
        ("env import -t 0x1", K::EnvironmentImported, High),
        ("env default -a", K::BuiltInDefaultUsed, Medium),
        ("saveenv", K::EnvironmentSaved, Low),
        ("env save", K::EnvironmentSaved, Low),
        ("askenv x", K::UserInput("askenv"), Medium),
        ("env ask x", K::UserInput("ask"), Medium),
        ("bootm 0x1:kernel", K::ImageWithoutConfiguration, Medium),
        ("bootm 0x1#c - 0x2", K::ImageWithoutConfiguration, Medium),
        ("bootm 0x1", K::LegacyImagePossible { accepted: None }, Low),
        ("bootm", K::LegacyImagePossible { accepted: None }, Low),
        ("setenv verify n", K::ImageCheckOff, High),
        ("env set -f verify no", K::ImageCheckOff, High),
        ("setenv bootcmd reset", K::BootCommandRewritten, Low),
        ("vendor_start", unresolved(U::UnknownCommand), Medium),
        ("e x", unresolved(U::AmbiguousCommand), Medium),
        ("${x}", unresolved(U::CommandFromVariable), Medium),
        ("a${x}", unresolved(U::CommandFromVariable), Medium),
        ("run ${x}", unresolved(U::RunTargetFromVariable), Medium),
        ("run boot_${x}", unresolved(U::RunTargetFromVariable), Medium),
        ("run missing", unresolved(U::RunTargetMissing), Medium),
        ("load ${i} 0:1 0x1 f", unresolved(U::InterfaceFromVariable), Medium),
        ("setenv ${n} 1", unresolved(U::NameFromVariable), Medium),
        ("setenv verify ${v}", unresolved(U::ValueFromVariable), Medium),
        ("setexpr verify 1 + 1", unresolved(U::ValueFromVariable), Medium),
    ];
    for (command, kind, expected) in cases {
        let text = format!("bootcmd={command}\n");
        let report = audit(&text);
        let found = find(&report, kind).unwrap_or_else(|| panic!("nothing for {command}"));
        assert_eq!(found.severity, expected, "{command}");
        assert_eq!(found.reach, Some(Reach::Direct), "{command}");
        assert!(found
            .variable
            .is_some_and(|name| name.as_bytes() == Some(&b"bootcmd"[..])));
    }
}

#[test]
fn commands_without_a_finding() {
    for command in [
        "echo hi; sleep 1; reset",
        "bootm 0x1#conf-1",
        "bootm ${addr}#${conf}",
        "bootm start 0x1#conf-1; bootm loados; bootm go",
        "mmc dev 0 && cp.b 0x1 0x2 3",
        "bootflow list",
        "usb start",
    ] {
        let text = format!("bootdelay=-2\nbootcmd={command}\n");
        assert_eq!(
            kinds(&audit(&text)),
            [
                FindingKind::LinuxAccessUnknown,
                FindingKind::KernelArgumentsNotSeen
            ],
            "{command}"
        );
    }
}

#[test]
fn long_words_are_unknown() {
    let text = format!("bootcmd={}\n", "x".repeat(65));
    let report = audit(&text);
    assert!(has(&report, unresolved(UnresolvedReason::WordTooLong)));
}

#[test]
fn context_changes_severity() {
    let text = b"bootcmd=dhcp; bootm 0x1\n";
    let signed = Context::new().with_signature_required(true);
    assert_eq!(
        severity(&audit_text(text, &signed), DHCP),
        Some(Severity::Medium)
    );
    let accepted = Some(true);
    let legacy = Context::new().with_legacy_images(true);
    assert_eq!(
        severity(
            &audit_text(text, &legacy),
            FindingKind::LegacyImagePossible { accepted }
        ),
        Some(Severity::High)
    );
    let fit_only = Context::new().with_legacy_images(false);
    assert!(!kinds(&audit_text(text, &fit_only))
        .iter()
        .any(|kind| matches!(kind, FindingKind::LegacyImagePossible { .. })));
}

#[test]
fn reach_of_commands() {
    let cases = [
        ("dhcp", Reach::Direct),
        ("echo a; dhcp", Reach::Direct),
        ("true && echo a; dhcp", Reach::Direct),
        ("if dhcp; then echo a; fi", Reach::Direct),
        ("bootm 0x1#c; dhcp", Reach::Fallback),
        ("true && dhcp", Reach::Conditional),
        ("bootm 0x1#c || dhcp", Reach::Conditional),
        ("if true; then echo a; else dhcp; fi", Reach::Conditional),
        ("echo a # dhcp", Reach::Possible),
        ("echo a # if x; then dhcp; fi", Reach::Possible),
        // Followed first as possible, then as direct.
        ("run n${x}; run net", Reach::Possible),
    ];
    for (command, expected) in cases {
        let text = format!("bootcmd={command}\nnet=dhcp\n");
        assert_eq!(reach(&text, DHCP), Some(expected), "{command}");
    }
    let text = "bootcmd=run n${x}; run net\nnet=dhcp\n";
    let report = audit(text);
    assert!(report
        .findings()
        .iter()
        .any(|found| found.kind == DHCP && found.reach == Some(Reach::Direct)));

    // Possible findings are one step less severe.
    let report = audit("bootcmd=echo a # dhcp\n");
    assert_eq!(severity(&report, DHCP), Some(Severity::Medium));
}

#[test]
fn other_roots() {
    let cases = [
        ("preboot=dhcp\n", Reach::Direct),
        ("altbootcmd=dhcp\n", Reach::Conditional),
        ("menucmd=dhcp\n", Reach::Conditional),
        ("failbootcmd=dhcp\n", Reach::Conditional),
        ("localcmd=dhcp\n", Reach::Conditional),
        ("fastboot_bootcmd=dhcp\n", Reach::Conditional),
        ("fdt_fixup=dhcp\n", Reach::Conditional),
        ("button_cmd_0=dhcp\n", Reach::Conditional),
        ("bootmenu_0=Network=dhcp\n", Reach::Conditional),
    ];
    for (text, expected) in cases {
        assert_eq!(reach(text, DHCP), Some(expected), "{text}");
    }
    // Nothing runs this one.
    assert_eq!(reach("netboot=dhcp\n", DHCP), None);
    assert!(has(&audit("bootcmd=\n"), FindingKind::BootCommandMissing));
}

#[test]
fn run_is_followed() {
    let report = audit("bootcmd=run a\na=env run net\nnet=dhcp\n");
    let found = find(&report, DHCP).unwrap();
    assert_eq!(found.variable.unwrap().as_bytes(), Some(&b"net"[..]));
    assert_eq!(found.reach, Some(Reach::Direct));

    // The name in a stored variable, a command in a stored variable, and `boot`.
    assert!(has(&audit("bootcmd=run ${t}\nt=net\nnet=dhcp\n"), DHCP));
    assert!(has(&audit("bootcmd=${c}\nc=dhcp\n"), DHCP));
    assert!(has(&audit("bootcmd=dhcp\npreboot=boot\n"), DHCP));

    // Every duplicate is followed.
    let report = audit("bootcmd=run a\na=dhcp\na=usbboot\n");
    assert!(has(&report, DHCP) && has(&report, FindingKind::UsbLoad("usbboot")));

    // The common loop over boot targets.
    let text = "bootcmd=for t in mmc0 net; do run boot_${t}; done\nboot_net=dhcp\n";
    assert_eq!(reach(text, DHCP), Some(Reach::Possible));
}

#[test]
fn values_set_by_scripts_are_followed() {
    let rewritten = unresolved(UnresolvedReason::RunTargetRewritten);
    let report = audit("bootcmd=setenv n 'echo a; dhcp'; run n\n");
    assert!(has(&report, DHCP) && has(&report, rewritten));

    // `preboot` stands after `bootcmd` in the listing but runs before it.
    let report = audit("bootcmd=run n\npreboot=setenv n dhcp\n");
    assert!(has(&report, DHCP) && has(&report, rewritten));

    let text = "bootcmd=setenv n 'if true; then dhcp; fi'; run n\n";
    assert_eq!(reach(text, DHCP), Some(Reach::Conditional));
    assert!(!has(
        &audit(text),
        unresolved(UnresolvedReason::UnknownCommand)
    ));

    let text = "bootcmd=setenv bootcmd 'dhcp; boot'\n";
    assert_eq!(reach(text, DHCP), Some(Reach::Conditional));
}

#[test]
fn cycles_and_depth() {
    let report = audit("bootcmd=run a\na=run bootcmd\n");
    assert!(has(&report, FindingKind::RunCycle));
    assert!(!has(&report, FindingKind::LimitReached(Limit::Depth)));

    // bootcmd is level 0, v0 level 1, v7 level 8, v8 level 9.
    let chain = |last: usize| {
        let mut text = String::from("bootcmd=run v0\n");
        for level in 0..last {
            text += &format!("v{level}=run v{}\n", level + 1);
        }
        text + &format!("v{last}=dhcp\n")
    };
    let text = chain(7);
    let report = audit(&text);
    assert!(has(&report, DHCP));
    assert!(!has(&report, FindingKind::LimitReached(Limit::Depth)));
    let text = chain(8);
    let report = audit(&text);
    assert!(!has(&report, DHCP));
    assert!(has(&report, FindingKind::LimitReached(Limit::Depth)));
}

#[test]
fn capacity_limits_are_reported() {
    // `bootcmd` and 47 more are 48 visited variables.
    let wide = |count: usize| {
        let mut text = String::from("bootcmd=run");
        for index in 0..count {
            text += &format!(" v{index}");
        }
        text.push('\n');
        for index in 0..count {
            text += &format!("v{index}=reset\n");
        }
        text
    };
    let limit = FindingKind::LimitReached(Limit::Visited);
    let text = wide(47);
    assert!(!has(&audit(&text), limit));
    let text = wide(48);
    assert!(has(&audit(&text), limit));

    let sets = |count: usize| {
        let mut text = String::from("bootcmd=");
        for index in 0..count {
            text += &format!("setenv v{index} 1;");
        }
        text + "\n"
    };
    let limit = FindingKind::LimitReached(Limit::SetNames);
    let text = sets(32);
    assert!(!has(&audit(&text), limit));
    let text = sets(33);
    assert!(has(&audit(&text), limit));
}

#[test]
fn lookup_limit_is_reported() {
    let limit = FindingKind::LimitReached(Limit::Lookups);
    let text = format!("bootcmd=run{}\n", " m".repeat(512));
    assert!(!has(&audit(&text), limit));
    let text = format!("bootcmd=run{}\n", " m".repeat(513));
    assert!(has(&audit(&text), limit));
}

#[test]
fn escaped_line_end_does_not_hide_a_command() {
    // `printenv` without a name puts a backslash before a line end inside a value.
    let report = audit("bootcmd=echo a\\\ndhcp\n");
    assert!(has(&report, DHCP));
    assert!(has(&report, FindingKind::ValueEscaped));
}

#[test]
fn parentheses_do_not_hide_a_command() {
    let report = audit("bootcmd=(dhcp)\n");
    assert!(has(&report, unresolved(UnresolvedReason::UnknownCommand)));
}
