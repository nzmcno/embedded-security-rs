//! Interfaces, ports and lists of hosts.

mod common;

use common::{check, check_global, samba, POLICY, SHARE};
use embedded_sec_smb_config_audit::{Policy, Program, Version};

/// Nothing about interfaces. The next line is line 5.
const BEFORE: &str = "\
[global]
smb encrypt = required
restrict anonymous = 2
disable netbios = yes
";

#[test]
fn interfaces() {
    check(
        BEFORE,
        SHARE,
        &POLICY,
        &[
            ("", &["high SMB-EVERYWHERE -"]),
            (
                "interfaces = br-lan",
                &["low SMB-BIND-MISSING 5", "high SMB-EVERYWHERE -"],
            ),
            (
                "bind interfaces only = yes",
                &["low SMB-NO-EFFECT 5", "high SMB-EVERYWHERE -"],
            ),
            (
                "interfaces = lo br-lan\nbind interfaces only = maybe",
                &[
                    "medium SMB-VALUE-UNCLEAR 6",
                    "low SMB-BIND-MISSING 5",
                    "high SMB-EVERYWHERE -",
                ],
            ),
            ("interfaces = lo br-lan\nbind interfaces only = yes", &[]),
            (
                "interfaces = br-lan\nbind interfaces only = yes",
                &["info SMB-LOOPBACK-MISSING 5"],
            ),
            (
                "interfaces = lo wan0\nbind interfaces only = yes",
                &["high SMB-OUTSIDE 5"],
            ),
            (
                "interfaces = *\nbind interfaces only = yes",
                &["high SMB-OUTSIDE 5"],
            ),
            (
                "interfaces = lo eth5\nbind interfaces only = yes",
                &["medium SMB-INTERFACE-UNKNOWN 5"],
            ),
            (
                "interfaces = 127.0.0.1/8, 192.168.1.1/24\nbind interfaces only = yes",
                &[],
            ),
            (
                "interfaces = lo 203.0.113.1/24\nbind interfaces only = yes",
                &["high SMB-OUTSIDE 5"],
            ),
        ],
    );
}

#[test]
fn firewall_and_missing_policy() {
    let text = "interfaces = lo wan0\nbind interfaces only = yes";
    check(
        BEFORE,
        SHARE,
        &POLICY.with_firewall(),
        &[("", &["low SMB-EVERYWHERE -"]), (text, &["low SMB-OUTSIDE 5"])],
    );
    let program = Program::Samba(Some(Version::new(4, 20, 0)));
    check(
        BEFORE,
        SHARE,
        &Policy::new(program, &[], &[]),
        &[
            ("", &["medium SMB-EVERYWHERE -"]),
            (text, &["medium SMB-INTERFACE-UNKNOWN 5"]),
        ],
    );
}

#[test]
fn hosts() {
    check(
        BEFORE,
        SHARE,
        &POLICY,
        &[
            ("hosts allow = 192.168.1. 127.", &["medium SMB-EVERYWHERE -"]),
            ("hosts deny = ALL", &["medium SMB-EVERYWHERE -"]),
            (
                "allow hosts = ALL",
                &["medium SMB-HOSTS-WIDE 5", "high SMB-EVERYWHERE -"],
            ),
            (
                "hosts allow = 192.168.1.;ALL",
                &["medium SMB-HOSTS-WIDE 5", "high SMB-EVERYWHERE -"],
            ),
            (
                "hosts allow = *",
                &["medium SMB-HOSTS-WIDE 5", "high SMB-EVERYWHERE -"],
            ),
            (
                "hosts allow = 0.0.0.0/1 128.0.0.0/1",
                &["medium SMB-HOSTS-WIDE 5", "high SMB-EVERYWHERE -"],
            ),
            (
                "hosts allow = pc1",
                &["low SMB-HOSTS-BY-NAME 5", "medium SMB-EVERYWHERE -"],
            ),
            (
                "hosts allow = 192.168.1.\nhosts deny = ALL",
                &["medium SMB-EVERYWHERE -"],
            ),
            (
                "hosts allow = 192.168.1.\nhosts deny = 192.168.1.5",
                &["medium SMB-HOSTS-UNCLEAR 6", "high SMB-EVERYWHERE -"],
            ),
            (
                "hosts allow = 192.168.1.\nhosts deny = 0.0.0.0/0",
                &["medium SMB-HOSTS-IPV4-ONLY 6", "high SMB-EVERYWHERE -"],
            ),
            (
                "hosts deny = 192.0.2.",
                &["low SMB-HOSTS-DENY-ONLY 5", "high SMB-EVERYWHERE -"],
            ),
            ("hosts allow =", &["high SMB-EVERYWHERE -"]),
        ],
    );
}

#[test]
fn hosts_of_a_share() {
    let share = format!("{SHARE}hosts allow = ALL\n");
    check(
        &format!("[global]\n{}", common::QUIET),
        &share,
        &POLICY,
        &[
            // The global list counts, too.
            (
                "hosts allow = 192.168.1.",
                &["info SMB-HOSTS-TWICE 11", "medium SMB-HOSTS-WIDE 11"],
            ),
            ("", &["medium SMB-HOSTS-WIDE 11"]),
        ],
    );
}

#[test]
fn ports_and_netbios() {
    check_global(
        &POLICY,
        &[
            ("smb ports = 445 139", &[]),
            ("smb ports = 8445", &["info SMB-PORT 7"]),
            ("smb ports = 445 x", &["medium SMB-VALUE-UNCLEAR 7"]),
            (
                "server smb transports = tcp, +quic",
                &["medium SMB-NAME-TOO-NEW 7"],
            ),
            ("wins support = yes", &["low SMB-WINS 7"]),
            (
                "disable netbios = no",
                &["low SMB-REPEATED 7", "info SMB-NETBIOS -"],
            ),
        ],
    );
    check_global(
        &samba(4, 23, 0),
        &[
            ("server smb transports = tcp, +quic", &["low SMB-QUIC 7"]),
            ("server smb transports = tcp:1445", &["info SMB-PORT 7"]),
        ],
    );
}
