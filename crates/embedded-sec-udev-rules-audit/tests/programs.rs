//! `RUN`, `PROGRAM` and `IMPORT`.

mod common;

use common::check_each;

#[test]
fn programs_and_places() {
    check_each(&[
        (r#"RUN+="/usr/bin/touch /run/own""#, ""),
        (r#"RUN+="/usr/bin/own --x""#, "info PROGRAM"),
        (r#"PROGRAM=="/usr/bin/own""#, "info PROGRAM"),
        (r#"RUN+="own""#, "low PROGRAM-RELATIVE, info PROGRAM"),
        (r#"RUN+="./own""#, "low PROGRAM-RELATIVE, info PROGRAM"),
        (r#"IMPORT{program}="ata_id --export $devnode""#, ""),
        (r#"RUN+="/opt/own.sh""#, "info SCRIPT"),
        (r#"RUN+="/etc/own/start""#, "info SCRIPT"),
        (r#"RUN+="/tmp/own""#, "high WRITABLE-PLACE, info PROGRAM"),
        (
            r#"RUN+="../../../tmp/own""#,
            "high WRITABLE-PLACE, low PROGRAM-RELATIVE, info PROGRAM",
        ),
        (r#"RUN+="/home/own/x.sh""#, "medium USER-PLACE, info SCRIPT"),
        (r#"IMPORT{file}="/tmp/own""#, "high WRITABLE-PLACE"),
        (r#"IMPORT{file}="/run/own""#, ""),
        (
            r#"RUN+="/usr/bin/env A=b /usr/bin/timeout -s KILL 5 /tmp/own""#,
            "high WRITABLE-PLACE, info PROGRAM",
        ),
        (r#"RUN+="/usr/bin/systemd-run /usr/bin/own""#, "medium PROGRAM-UNCLEAR"),
        (r#"RUN="/usr/bin/touch /run/own""#, "low RUN-LIST-REPLACED"),
        (r#"RUN:="""#, "low RUN-LIST-REPLACED"),
        (r#"RUN+="/usr/bin/own 'x""#, "medium VALUE-UNCLEAR, info PROGRAM"),
        (
            r#"RUN+="/usr/bin/own --password x1""#,
            "medium SECRET, info PROGRAM",
        ),
    ]);
}

#[test]
fn shells() {
    check_each(&[
        (r#"RUN+="/bin/sh -c 'echo x'""#, "info SHELL"),
        (
            r#"RUN+="/bin/sh /tmp/own""#,
            "info SHELL, high WRITABLE-PLACE, info SCRIPT",
        ),
        (
            r#"RUN+="/bin/sh -c 'if true; then /tmp/own; fi'""#,
            "info SHELL, high WRITABLE-PLACE, info PROGRAM",
        ),
        (
            r#"RUN+="/bin/busybox sh -c 'telnetd -l /bin/sh'""#,
            "info SHELL, high CLEAR-TEXT-SERVICE",
        ),
        (
            r#"RUN+="/bin/sh -c 'sh -c x'""#,
            "info SHELL, medium PROGRAM-UNCLEAR",
        ),
        (r#"RUN+="/bin/sh -c""#, "info SHELL, medium VALUE-UNCLEAR"),
        (
            r#"RUN+="/bin/sh -c '$$OWN x'""#,
            "info SHELL, medium PROGRAM-UNCLEAR",
        ),
        (
            r#"RUN+="/bin/sh -c '. /tmp/own'""#,
            "info SHELL, high WRITABLE-PLACE, info SCRIPT",
        ),
        (
            r#"RUN+="/bin/sh -c 'cat /run/own | sh'""#,
            "info SHELL, medium PROGRAM-UNCLEAR",
        ),
        (
            r#"RUN+="/bin/sh -c 'eval x'""#,
            "info SHELL, medium PROGRAM-UNCLEAR",
        ),
        (
            r#"RUN+="/bin/sh -c '</dev/null telnetd'""#,
            "info SHELL, high CLEAR-TEXT-SERVICE",
        ),
        (r#"RUN+="/bin/sh -c 'echo x > /run/own 2>&1'""#, "info SHELL"),
        (r#"RUN+="/bin/s'h' -c x""#, "medium PROGRAM-UNCLEAR"),
    ]);
}

#[test]
fn programs_that_start_others() {
    check_each(&[
        (
            r#"RUN+="/usr/bin/taskset 1 /usr/bin/own""#,
            "medium PROGRAM-UNCLEAR",
        ),
        (
            r#"RUN+="/sbin/ip netns exec own /usr/bin/own""#,
            "medium PROGRAM-UNCLEAR",
        ),
        (r#"RUN+="/sbin/ip link set own up""#, "info PROGRAM"),
    ]);
}

#[test]
fn text_behind_options() {
    let in_shell = "info SHELL, high TEXT-IN-SHELL(Device)";
    let in_language = "info PROGRAM, high TEXT-IN-SHELL(Device)";
    check_each(&[
        (r#"RUN+="/bin/bash -o pipefail -c 'echo $attr{serial}'""#, in_shell),
        (r#"RUN+="/bin/bash -ec 'echo $attr{serial}'""#, in_shell),
        (r#"RUN+="/bin/bash --rcfile /run/a -c 'echo $attr{serial}'""#, in_shell),
        (r#"RUN+="/usr/bin/python3 -W ignore -c 'x $attr{serial}'""#, in_language),
        (r#"RUN+="/usr/bin/php -r 'x $attr{serial}'""#, in_language),
        (r#"RUN+="/usr/bin/node --eval 'x $attr{serial}'""#, in_language),
        (r#"RUN+="/usr/bin/perl -e'x $attr{serial}'""#, in_language),
        // The name of the script.
        (
            r#"RUN+="/bin/sh /srv/$attr{serial}""#,
            "info SHELL, high TEXT-IN-PROGRAM(Device), info SCRIPT",
        ),
    ]);
}

#[test]
fn inserted_text() {
    check_each(&[
        // Rules of systemd take it from the device as it is.
        (
            r#"RUN+="/bin/sh -c 'echo $env{ID_SERIAL}'""#,
            "info SHELL, high TEXT-IN-SHELL(Device)",
        ),
        (
            r#"RUN+="/bin/sh -c 'echo $attr{serial}'""#,
            "info SHELL, high TEXT-IN-SHELL(Device)",
        ),
        (
            r#"RUN+="/bin/sh -c 'echo %c'""#,
            "info SHELL, medium TEXT-IN-SHELL(Unknown)",
        ),
        (
            r#"RUN+="/bin/sh -c 'echo $env{ID_FS_LABEL}'""#,
            "info SHELL, low TEXT-IN-SHELL(Cleaned)",
        ),
        // The shell reads the variable itself, and names of the kernel are harmless.
        (r#"RUN+="/bin/sh -c 'echo $$ID_FS_LABEL %k'""#, "info SHELL"),
        (
            r#"RUN+="/usr/bin/python3 -c 'x $attr{serial}'""#,
            "info PROGRAM, high TEXT-IN-SHELL(Device)",
        ),
        (
            r#"RUN+="/usr/bin/$attr{serial}""#,
            "high TEXT-IN-PROGRAM(Device)",
        ),
        (r#"RUN+="$env{REMOVE_CMD}""#, "medium TEXT-IN-PROGRAM(Unknown)"),
        (r#"RUN+="/usr/bin/own-%k""#, "medium PROGRAM-UNCLEAR"),
        (
            r#"RUN+="/usr/bin/own $attr{serial}""#,
            "info PROGRAM, low TEXT-IN-ARGUMENT(Device)",
        ),
        (
            r#"RUN+="/usr/bin/own %c""#,
            "info PROGRAM, info TEXT-IN-ARGUMENT(Unknown)",
        ),
        (
            r#"RUN+="/usr/bin/own /srv/$attr{serial}""#,
            "info PROGRAM, medium TEXT-IN-PATH(Device)",
        ),
        (
            r#"IMPORT{file}="/run/own-$attr{serial}""#,
            "medium TEXT-IN-PATH(Device)",
        ),
        (r#"RUN+="/usr/bin/own $HOME""#, "medium VALUE-UNCLEAR, info PROGRAM"),
        (r#"IMPORT{builtin}="hwdb $attr{serial}""#, ""),
    ]);
}

#[test]
fn what_programs_do() {
    check_each(&[
        (r#"RUN+="/usr/bin/gdbserver :1 own""#, "high DEBUG"),
        (r#"RUN+="/bin/nc 192.0.2.1 80""#, "medium NET-TOOL"),
        (r#"RUN+="/usr/sbin/in.tftpd""#, "medium CLEAR-TEXT-SERVICE"),
        (r#"RUN+="/bin/mount /dev/%k /srv/own""#, "medium MOUNT"),
        (
            r#"RUN+="/bin/mount -o nosuid,nodev,noexec /dev/%k /srv/own""#,
            "low MOUNT",
        ),
        (r#"RUN+="/bin/mount -a""#, "low MOUNT"),
        (
            r#"RUN+="/bin/mount /dev/%k /media/$env{ID_FS_LABEL}""#,
            "medium MOUNT, low TEXT-IN-PATH(Cleaned)",
        ),
        (
            r#"RUN+="/usr/bin/udisksctl mount -b $devnode""#,
            "low AUTOMATIC-MOUNT",
        ),
        (r#"RUN+="/sbin/modprobe own""#, "info KERNEL-MODULE"),
        (
            r#"RUN+="/sbin/insmod /tmp/own.ko""#,
            "info KERNEL-MODULE, high WRITABLE-PLACE",
        ),
        (
            r#"RUN{builtin}+="kmod load $env{MODALIAS}""#,
            "info KERNEL-MODULE",
        ),
        (
            r#"RUN+="/bin/systemctl --no-block start own.service""#,
            "info UNIT",
        ),
        (
            r#"RUN+="/bin/systemctl start debug-shell.service""#,
            "info UNIT, high DEBUG",
        ),
        (r#"RUN+="/bin/systemctl stop own.service""#, ""),
    ]);
}
