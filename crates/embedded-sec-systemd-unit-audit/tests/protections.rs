//! Protections that are on, off, or on and cancelled later.

mod common;

use common::{findings, protections, service, visited, whole};
use embedded_sec_systemd_unit_audit::{
    Activation, FindingKind, ImagePurpose, Protection, ProtectionState, Protections, Unit,
    UnitKind,
};

#[test]
fn cancelled_by_a_drop_in() {
    let unit = "[Service]\nExecStart=/bin/true\nNoNewPrivileges=yes\nProtectSystem=strict\n";
    let drop_in = "[Service]\nNoNewPrivileges=no\n";
    assert_eq!(service(&[unit]), [""; 0]);
    assert_eq!(service(&[unit, drop_in]), ["medium CANCELLED 1:2"]);
    let found = findings(UnitKind::Service, &[unit, drop_in]);
    assert!(found.iter().any(|finding| {
        finding.kind == FindingKind::ProtectionCancelled(Protection::NoNewPrivileges)
    }));

    let all = protections(&[unit, drop_in]);
    let state = |protection| all.state(protection);
    assert_eq!(state(Protection::NoNewPrivileges), ProtectionState::Cancelled);
    assert_eq!(state(Protection::ProtectSystem), ProtectionState::On);
    assert_eq!(state(Protection::PrivateTmp), ProtectionState::NotSet);
}

#[test]
fn order_of_the_files_counts() {
    let on = "[Service]\nPrivateTmp=yes\n";
    let off = "[Service]\nPrivateTmp=no\n";
    assert_eq!(service(&[on, off]), ["medium CANCELLED 1:2"]);
    assert_eq!(service(&[off, on]), [""; 0]);
    assert_eq!(service(&[off]), ["info OFF 0:2"]);
}

#[test]
fn every_setting_is_known() {
    for (protection, on, off) in [
        (Protection::User, "daemon", "root"),
        (Protection::DynamicUser, "yes", "no"),
        (Protection::NoNewPrivileges, "yes", "no"),
        (Protection::CapabilityBoundingSet, "CAP_KILL", "~"),
        (Protection::SystemCallFilter, "@system-service", ""),
        (Protection::SystemCallArchitectures, "native", ""),
        (Protection::RestrictAddressFamilies, "AF_UNIX", ""),
        (Protection::RestrictNamespaces, "yes", "no"),
        (Protection::RestrictRealtime, "yes", "no"),
        (Protection::RestrictSuidSgid, "yes", "no"),
        (Protection::MemoryDenyWriteExecute, "yes", "no"),
        (Protection::LockPersonality, "yes", "no"),
        (Protection::ProtectSystem, "full", "no"),
        (Protection::ProtectHome, "read-only", "no"),
        (Protection::ProtectProc, "invisible", "default"),
        (Protection::ProcSubset, "pid", "all"),
        (Protection::ProtectHostname, "yes", "no"),
        (Protection::ProtectClock, "yes", "no"),
        (Protection::ProtectKernelTunables, "yes", "no"),
        (Protection::ProtectKernelModules, "yes", "no"),
        (Protection::ProtectKernelLogs, "yes", "no"),
        (Protection::ProtectControlGroups, "strict", "no"),
        (Protection::PrivateTmp, "disconnected", "no"),
        (Protection::PrivateDevices, "yes", "no"),
        (Protection::PrivateNetwork, "yes", "no"),
        (Protection::PrivateUsers, "self", "no"),
        (Protection::PrivateMounts, "yes", "no"),
        (Protection::PrivateIpc, "yes", "no"),
        (Protection::PrivatePids, "yes", "no"),
        (Protection::DevicePolicy, "closed", "auto"),
    ] {
        let key = protection.key();
        let text = format!("[Service]\n{key}={on}\n");
        assert_eq!(service(&[&text]), [""; 0], "{key}");
        assert_eq!(
            protections(&[&text]).state(protection),
            ProtectionState::On,
            "{key}"
        );
        let text = format!("[Service]\n{key}={on}\n{key}={off}\n");
        assert_eq!(service(&[&text]), ["medium CANCELLED 0:3"], "{key}");
    }
}

#[test]
fn values_that_are_not_clear() {
    assert_eq!(
        service(&["[Service]\nPrivateTmp=ture\n"]),
        ["medium PROTECTION-UNCLEAR 0:2"]
    );
    assert_eq!(
        service(&["[Service]\nUser=%i\n"]),
        ["medium PROTECTION-UNCLEAR 0:2"]
    );
    assert_eq!(
        service(&["[Service]\nPrivateNetwork=yes\nNetworkNamespacePath=/run/x\n"]),
        ["medium PROTECTION-UNCLEAR 0:2"]
    );
    assert_eq!(
        service(&["[Service]\nPrivateIPC=yes\nIPCNamespacePath=/run/x\n"]),
        ["medium PROTECTION-UNCLEAR 0:2"]
    );
}

#[test]
fn exceptions_are_mentioned() {
    for key in ["PermissionsStartOnly", "RootDirectoryStartOnly"] {
        let text = |value: &str| format!("[Service]\n{key}={value}\n");
        assert_eq!(service(&[&text("yes")]), ["low EXCEPTION 0:2"], "{key}");
        assert_eq!(service(&[&text("no")]), [""; 0], "{key}");
    }
    for (key, value) in [
        ("ReadWritePaths", "/var"),
        ("ExecPaths", "/opt"),
        ("BindPaths", "/etc"),
        ("DeviceAllow", "/dev/mem rw"),
        ("DelegateNamespaces", "yes"),
        ("Delegate", "yes"),
        ("OpenFile", "/etc/x"),
    ] {
        let text = |value: &str| format!("[Service]\n{key}={value}\n");
        assert_eq!(service(&[&text(value)]), ["info EXCEPTION 0:2"], "{key}");
        assert_eq!(service(&[&text("")]), [""; 0], "{key}");
    }
}

#[test]
fn lists_that_allow_more_later() {
    let unit = "[Service]\nSystemCallFilter=@system-service\nSystemCallFilter=~@mount\n";
    assert_eq!(service(&[unit]), [""; 0]);
    assert_eq!(
        service(&[unit, "[Service]\nSystemCallFilter=@mount\n"]),
        ["low WIDENED 1:2"]
    );
    assert_eq!(
        service(&["[Service]\nProtectSystem=strict\nProtectSystem=full\n"]),
        ["low WIDENED 0:3"]
    );
}

#[test]
fn missing_protections_are_information() {
    let plain = "[Service]\nExecStart=/bin/true\n";
    let findings = |line: &str| whole(UnitKind::Service, &[plain, line]);
    assert_eq!(findings(""), ["info ROOT", "info NO-PROTECTION"]);
    assert_eq!(findings("[Service]\nUser=daemon\n"), ["info NO-PROTECTION"]);
    assert_eq!(findings("[Service]\nPrivateTmp=yes\n"), ["info ROOT"]);
    assert_eq!(findings("[Service]\nDynamicUser=yes\n"), [""; 0]);
    assert_eq!(
        findings("[Service]\nDynamicUser=yes\nUser=root\n"),
        ["info ROOT"]
    );
    assert_eq!(
        findings("[Service]\nStandardInput=socket\n"),
        ["medium ROOT", "info NO-PROTECTION"]
    );
}

#[test]
fn capabilities_for_the_program() {
    assert_eq!(
        service(&["[Service]\nAmbientCapabilities=CAP_NET_ADMIN\n"]),
        ["low CAPABILITIES 0:2"]
    );
    assert_eq!(
        service(&["[Service]\nAmbientCapabilities=~CAP_KILL\n"]),
        ["medium CAPABILITIES 0:2"]
    );
    assert_eq!(
        service(&["[Service]\nAmbientCapabilities=CAP_KILL\nAmbientCapabilities=\n"]),
        ["info RESET 0:3"]
    );
}

#[test]
fn network_filters_are_only_mentioned() {
    assert_eq!(
        service(&["[Service]\nIPAddressDeny=any\nIPAddressAllow=192.0.2.0/24\n"]),
        ["info FILTER 0:2"]
    );
}

fn all_unclear(protections: &Protections) -> bool {
    protections
        .iter()
        .all(|(_, state)| state == ProtectionState::Unclear)
}

#[test]
fn unread_text_makes_every_state_unclear() {
    let good = "[Service]\nExecStart=/bin/true\nPrivateTmp=yes\n";
    assert!(!all_unclear(&protections(&[good])));
    let long = format!("[Service]\nX={}\n", "a".repeat(3000));
    assert!(all_unclear(&protections(&[good, &long])));
    assert!(all_unclear(&protections(&[good, "[Service]\nX=a\0b\n"])));
    assert!(all_unclear(&protections(&[good, &"\n".repeat(3000)])));
    // systemd may not read what follows a broken section.
    assert!(all_unclear(&protections(&["[Service]\n[X\nPrivateTmp=yes\n"])));
    assert!(all_unclear(&protections(&["[Service]\r[Service]\nPrivateTmp=yes\n"])));
    assert!(all_unclear(&protections(&[])));
    assert!(all_unclear(&protections(&[""])));
    // systemd may ignore a line that is not UTF-8.
    let files: [&[u8]; 1] = [b"[Service]\nPrivateTmp=yes \xFF\n"];
    let unit = Unit::new(UnitKind::Service, &files, Activation::Started);
    assert!(all_unclear(&visited(&unit, ImagePurpose::Release).1));
    // A cancelled protection is reported all the same.
    assert_eq!(
        service(&[good, "[Service]\nPrivateTmp=no\nX=a\0b\n"]),
        ["high NUL 1:3", "medium LINE 1:3", "medium CANCELLED 1:2"]
    );
}
