//! Which files and lines count, and lines with an unusual form.

mod common;

use common::{audit, audit_files, host};
use embedded_sec_sysctl_config_audit::{
    audit_sysctl, ConfigFile, DeviceRole, FindingKind, Place, Setting, Severity, Tool,
    MAX_ASSIGNMENTS, MAX_FILES, MAX_TOTAL_LEN,
};

const NOTHING: [&str; 0] = [];

/// Findings for a host.
fn for_tool(text: &str, tool: Tool) -> Vec<String> {
    audit(text, tool, DeviceRole::Host)
}

#[test]
fn a_later_line_counts() {
    let text = "fs.suid_dumpable = 1\nfs.suid_dumpable = 0\n";
    for tool in [Tool::ProcpsLoad, Tool::ProcpsSystem, Tool::SystemdSysctl] {
        assert_eq!(for_tool(text, tool), ["low OVERRIDDEN 1"]);
    }
    let text = "fs.suid_dumpable = 0\nfs.suid_dumpable = 1\n";
    assert_eq!(host(text), ["low OVERRIDDEN 1", "high WEAK 2"]);
    // The same value again is no finding.
    assert_eq!(host("kernel.kptr_restrict=1\nkernel/kptr_restrict = 1"), NOTHING);
}

#[test]
fn without_a_documented_order_every_value_is_judged() {
    let text = "fs.suid_dumpable = 1\nfs.suid_dumpable = 0\n";
    assert_eq!(for_tool(text, Tool::BusyBoxLoad), ["medium ORDER 1", "high WEAK 1"]);
    assert_eq!(
        for_tool(text, Tool::Unknown),
        ["low TOOL -", "medium ORDER 1", "high WEAK 1"]
    );
    assert_eq!(for_tool("fs.suid_dumpable=0", Tool::BusyBoxLoad), NOTHING);
}

#[test]
fn values_that_cannot_be_taken_back() {
    let text = "kernel.yama.ptrace_scope = 3\nkernel.yama.ptrace_scope = 0\n";
    assert_eq!(host(text), ["low LATCHED 2"]);
    // systemd is documented to use the last entry; that it writes the others is not.
    assert_eq!(
        for_tool(text, Tool::SystemdSysctl),
        ["low OVERRIDDEN 1", "low WEAK 2"]
    );
    let text = "kernel.kexec_load_disabled = 0\nkernel.kexec_load_disabled = 1\n";
    assert_eq!(host(text), ["low OVERRIDDEN 1"]);
}

#[test]
fn name_and_directory_decide() {
    let files = [
        ConfigFile::sysctl_conf(b"fs.suid_dumpable = 0"),
        ConfigFile::new(Place::Etc, b"90-a.conf", b"fs.suid_dumpable = 1"),
        ConfigFile::new(Place::UsrLib, b"90-a.conf", b"kernel.sysrq = 1"),
    ];
    assert_eq!(
        audit_files(&files, Tool::ProcpsSystem, DeviceRole::Host),
        // By name: file 1, file 2, then /etc/sysctl.conf.
        ["info REPLACED 2:-", "low OVERRIDDEN 1:1"]
    );
    assert_eq!(
        audit_files(&files, Tool::SystemdSysctl, DeviceRole::Host),
        ["info REPLACED 2:-", "medium NOT-READ 0:-", "high WEAK 1:1"]
    );
}

#[test]
fn an_empty_file_replaces_another_one() {
    let files = [
        ConfigFile::new(Place::Lib, b"10-x.conf", b"kernel.sysrq = 1"),
        ConfigFile::new(Place::Etc, b"10-x.conf", b""),
    ];
    let report = audit_sysctl::<8>(&files, Tool::ProcpsSystem, DeviceRole::Host);
    assert_eq!(report.highest_severity(), Some(Severity::Info));
    assert!(report.missing().contains(Setting::Sysrq));
    assert_eq!(report.missing().len(), 43);
}

#[test]
fn spellings_of_a_line() {
    for text in [
        "kernel.sysrq=1",
        "  kernel.sysrq\t=\t1  ",
        "kernel/sysrq = 1",
        "kernel.sysrq = 0x1",
        "kernel.sysrq = 01",
        "# kernel.sysrq = 0\nkernel.sysrq = 1\n; kernel.sysrq = 0",
    ] {
        let found = host(text);
        assert_eq!(found.len(), 1, "{text}");
        assert!(found[0].starts_with("medium WEAK"), "{text}");
    }
    assert_eq!(host("/kernel/sysrq = 1"), ["medium NAME 1", "medium WEAK 1"]);
    assert_eq!(host("- kernel.sysrq = 1"), ["low DASH 1", "medium WEAK 1"]);
    assert_eq!(host("kernel.sysrq = 1\r\n"), ["medium CR 1", "medium WEAK 1"]);
    assert_eq!(
        host("\u{FEFF}kernel.sysrq = 1"),
        ["medium BOM 1", "medium WEAK 1"]
    );
}

#[test]
fn masks_of_sysrq() {
    for (value, expected) in [
        ("0", None),
        ("1", Some("medium WEAK 1")),
        ("0x1ff", Some("medium WEAK 1")),
        ("510", Some("medium WEAK 1")),
        ("64", Some("medium WEAK 1")),
        ("0x1b6", Some("low WEAK 1")),
        ("176", Some("info NOTE 1")),
        ("0xB0", Some("info NOTE 1")),
        ("0x200", Some("medium VALUE 1")),
    ] {
        let found = host(&format!("kernel.sysrq = {value}"));
        assert_eq!(found.first().map(String::as_str), expected, "{value}");
        assert!(found.len() <= 1, "{value}");
    }
}

#[test]
fn undocumented_format() {
    assert_eq!(
        for_tool("-kernel/sysrq = 0", Tool::BusyBoxLoad),
        ["low SEPARATOR 1", "low DASH 1"]
    );
    assert_eq!(for_tool("-kernel.sysrq", Tool::BusyBoxLoad), ["medium NO-EQUALS 1"]);
    assert_eq!(for_tool("kernel.sysrq", Tool::SystemdSysctl), ["medium NO-EQUALS 1"]);
}

#[test]
fn lines_that_are_not_evaluated() {
    assert_eq!(host("kernel.sysrq 1"), ["medium NO-EQUALS 1"]);
    assert_eq!(host("kernel sysrq = 1"), ["medium NAME 1"]);
    assert_eq!(host("= 1"), ["medium NAME 1"]);
    assert_eq!(host("Kernel.sysrq = 0"), ["medium NAME-WRONG 1"]);
    assert_eq!(host("net.ipv6.conf.all.rp_filter = 1"), ["medium NAME-WRONG 1"]);
    assert_eq!(host("kernel.* = 0"), ["medium PATTERN 1"]);
    assert_eq!(host("vm.swappiness = 10\nkernel.pid_max = 65536"), ["info OTHER -"]);
    assert_eq!(host("kernel.sysrq = 0\0\nkernel.sysrq = 0"), ["high NUL 1"]);
    assert_eq!(host("# \u{202E}\n# \u{202E}"), ["medium CHARACTER 1"]);

    let utf16 = [ConfigFile::plain(b"\xFF\xFEk\0=\x001\0")];
    assert_eq!(
        audit_files(&utf16, Tool::ProcpsLoad, DeviceRole::Host),
        ["high UTF16 0:-"]
    );
}

#[test]
fn unclear_values() {
    for value in ["", "\"0\"", "0 # off", "0 0", "no", "+0", "512", "-1"] {
        assert_eq!(host(&format!("kernel.sysrq = {value}")), ["medium VALUE 1"], "{value}");
    }
    assert_eq!(host("fs.protected_fifos = yes"), ["low VALUE 1"]);
    assert_eq!(host("kernel.randomize_va_space = 3"), ["medium VALUE 1"]);
    assert_eq!(host("kernel.modprobe ="), ["low VALUE 1"]);
    // Hexadecimal is documented for sysrq only.
    assert_eq!(host("kernel.kptr_restrict = 0x1"), ["low HEX 1"]);
    assert_eq!(host("kernel.kptr_restrict = 0x0"), ["low HEX 1", "low WEAK 1"]);
}

#[test]
fn settings_that_not_every_kernel_has() {
    assert_eq!(host("kernel.unprivileged_userns_clone = 0"), ["low DISTRIBUTION 1"]);
    assert_eq!(host("kernel.unprivileged_userns_clone = 1"), ["low WEAK 1"]);
    assert_eq!(host("net.bridge.bridge-nf-call-iptables = 1"), ["info MODULE 1"]);
}

#[test]
fn missing_settings_are_counted_once() {
    let files = [ConfigFile::plain(b"# nothing\n")];
    let report = audit_sysctl::<8>(&files, Tool::ProcpsLoad, DeviceRole::Router);
    let kinds: Vec<_> = report.iter().map(|finding| finding.kind).collect();
    assert_eq!(kinds, [FindingKind::SettingsMissing(43)]);

    let files = [ConfigFile::plain(b"net.ipv4.conf.all.rp_filter = 1\nkernel.sysrq = 0")];
    let report = audit_sysctl::<8>(&files, Tool::ProcpsLoad, DeviceRole::Router);
    assert_eq!(report.missing().len(), 41);
    assert!(!report.missing().contains(Setting::RpFilter));
}

#[test]
fn limits() {
    let no_files = audit_files(&[], Tool::ProcpsLoad, DeviceRole::Host);
    assert_eq!(no_files, ["high NO-FILES -:-"]);

    let files = [ConfigFile::plain(b"kernel.sysrq=0"); MAX_FILES + 1];
    let count = |files: &[ConfigFile<'_>]| audit_files(files, Tool::ProcpsLoad, DeviceRole::Host);
    assert_eq!(count(&files[..MAX_FILES]), NOTHING);
    assert_eq!(count(&files), ["high LIMIT -:-"]);

    let mut text = String::from("kernel.sysrq=1\n");
    text.push_str(&"#".repeat(MAX_TOTAL_LEN - text.len()));
    assert_eq!(host(&text), ["medium WEAK 1"]);
    text.push('#');
    assert_eq!(host(&text), ["high LIMIT -"]);

    let mut text = "kernel.sysrq=0\n".repeat(MAX_ASSIGNMENTS);
    assert_eq!(host(&text), NOTHING);
    text.push_str("kernel.sysrq=0\n");
    assert_eq!(host(&text), ["high LIMIT -"]);
    let files = [ConfigFile::plain(text.as_bytes())];
    let report = audit_sysctl::<8>(&files, Tool::ProcpsLoad, DeviceRole::Host);
    assert_eq!(report.missing().len(), 43);
}

#[test]
fn dropped_findings_are_counted() {
    let files = [ConfigFile::plain(b"kernel.dmesg_restrict = 0\nkernel.sysrq = 1")];
    let report = audit_sysctl::<1>(&files, Tool::ProcpsLoad, DeviceRole::Host);
    // Two weak values and the number of missing settings.
    assert_eq!((report.len(), report.dropped()), (1, 2));
    assert_eq!(report.highest_severity(), Some(Severity::Medium));
    assert_eq!(report.count(Severity::Low), 1);
}
