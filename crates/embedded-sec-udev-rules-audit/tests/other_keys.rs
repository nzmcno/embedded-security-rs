//! Links, properties, attributes, options and conditions.

mod common;

use common::check_each;

#[test]
fn links() {
    check_each(&[
        (r#"SYMLINK+="own-%n""#, ""),
        (r#"SYMLINK+="own-$attr{serial}""#, "low TEXT-IN-LINK(Device)"),
        (
            r#"SYMLINK+="disk/by-label/$env{ID_FS_LABEL}""#,
            "info TEXT-IN-LINK(Cleaned)",
        ),
        (
            r#"OPTIONS="string_escape=none", SYMLINK+="own-$attr{serial}""#,
            "medium TEXT-IN-LINK(Device)",
        ),
        (r#"SYMLINK-="own-$attr{serial}""#, ""),
        (r#"NAME="%c""#, "low TEXT-IN-LINK(Unknown)"),
        (r#"SYMLINK+="../own""#, "medium VALUE-WRONG"),
        (r#"ACTION=="remove", SYMLINK+="own""#, "low NO-EFFECT-ON-REMOVE"),
    ]);
}

#[test]
fn properties() {
    check_each(&[
        (r#"ENV{OWN}="1""#, ""),
        (r#"ENV{SYSTEMD_WANTS}="own@%k.service""#, "info UNIT"),
        (
            r#"ENV{SYSTEMD_WANTS}+="own@$attr{serial}.service""#,
            "info UNIT, low TEXT-IN-ARGUMENT(Device)",
        ),
        (
            r#"ENV{SYSTEMD_WANTS}="a.service telnet.socket""#,
            "info UNIT, high CLEAR-TEXT-SERVICE",
        ),
        (r#"ENV{UDISKS_AUTO}="1""#, "low AUTOMATIC-MOUNT"),
        (r#"ENV{UDISKS_AUTO}="0""#, ""),
        (r#"ENV{MQTT_PASSWORD}="x1""#, "medium SECRET"),
        (r#"ENV{OWN}="$HOME""#, "medium VALUE-UNCLEAR"),
    ]);
}

#[test]
fn attributes() {
    check_each(&[
        (r#"ATTR{power/control}="auto""#, ""),
        (
            r#"SUBSYSTEM=="usb", ATTR{authorized}=="0", ATTR{authorized}="1""#,
            "low USB-AUTHORIZED",
        ),
        (
            r#"SUBSYSTEM=="usb", ATTR{idVendor}=="1209", ATTR{authorized}="1""#,
            "info USB-AUTHORIZED",
        ),
        (r#"SUBSYSTEM=="usb", ATTR{authorized_default}="1""#, "low USB-AUTHORIZED"),
        (r#"SUBSYSTEM=="usb", ATTR{authorized_default}="0""#, ""),
        (r#"SUBSYSTEM=="usb", ATTR{authorized}="$env{X}""#, "medium VALUE-UNCLEAR"),
        (r#"SYSCTL{kernel/own}="1""#, "info KERNEL-PARAMETER"),
        (r#"SECLABEL{selinux}="own""#, "info SECURITY-LABEL"),
    ]);
}

#[test]
fn options() {
    check_each(&[
        (r#"OPTIONS+="watch""#, ""),
        (r#"OPTIONS+="link_priority=10""#, ""),
        (r#"OPTIONS+="log_level=debug""#, ""),
        (r#"OPTIONS+="log_level=err""#, "low LOG-LOWERED"),
        (r#"OPTIONS+="nowatch""#, "info WATCH-OFF"),
        (r#"OPTIONS+="last_rule""#, "medium OPTION-REMOVED"),
        (r#"OPTIONS="ignore_device, watch""#, "medium OPTION-REMOVED"),
        (r#"OPTIONS+="own""#, "low OPTION-UNKNOWN"),
    ]);
}

#[test]
fn conditions_that_never_hold() {
    check_each(&[
        (r#"KERNEL=="%k", ENV{A}="b""#, "medium NEVER-MATCHES"),
        (r#"SUBSYSTEM!="$env{X}", ENV{A}="b""#, ""),
        (r#"ACTION=="added", ENV{A}="b""#, "medium NEVER-MATCHES"),
        (r#"ACTION=="ADD", ENV{A}="b""#, "medium NEVER-MATCHES"),
        (r#"ACTION==i"ADD", ENV{A}="b""#, "info NEEDS-RELEASE"),
        (r#"ACTION=="add|x", ENV{A}="b""#, ""),
        (r#"ACTION=="*", ENV{A}="b""#, ""),
        (r#"KERNEL=="/dev/sda", ENV{A}="b""#, "medium NEVER-MATCHES"),
        (r#"KERNEL=="sda|/dev/sda", ENV{A}="b""#, ""),
        (r#"SUBSYSTEM=="", ENV{A}="b""#, "medium NEVER-MATCHES"),
        (r#"DRIVER=="", ENV{A}="b""#, ""),
        (r#"DEVPATH=="/sys/devices/*", ENV{A}="b""#, "medium NEVER-MATCHES"),
    ]);
}
