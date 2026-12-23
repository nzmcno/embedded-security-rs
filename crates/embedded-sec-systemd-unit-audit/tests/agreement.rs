//! Names that `embedded-sec-init-service-audit` judges in the same way.
//!
//! The two packages do not depend on each other. If a test here has to be changed,
//! look at `src/program.rs` and `src/audit.rs` of the other package as well.

mod common;

use common::{command, command_from, listen};

/// The command at a terminal, which is where init starts everything.
fn at_console(value: &str) -> Vec<String> {
    command_from("tty", value)
}

#[test]
fn shells() {
    for shell in [
        "sh",
        "ash",
        "bash",
        "dash",
        "hush",
        "lash",
        "msh",
        "sash",
        "ksh",
        "ksh93",
        "mksh",
        "lksh",
        "oksh",
        "pdksh",
        "yash",
        "zsh",
        "csh",
        "tcsh",
        "fish",
        "rbash",
        "rksh",
        "static-sh",
        "bash-static",
        "toysh",
    ] {
        let path = format!("/bin/{shell}");
        assert_eq!(at_console(&path), ["high CONSOLE-SHELL"], "{shell}");
        assert_eq!(command_from("socket", &path), ["high NET-SHELL"], "{shell}");
    }
}

#[test]
fn programs_that_start_a_shell() {
    for wrapper in [
        "exec",
        "command",
        "builtin",
        "env -i A=b",
        "nice -n 5",
        "ionice -c 3",
        "nohup",
        "setsid",
        "cttyhack",
        "time",
        "timeout 5",
        "stdbuf -o L",
        "chrt -f 5",
        "taskset 1",
        "setarch x86_64",
        "linux32",
        "linux64",
        "chroot /mnt",
        "setuidgid a",
        "envuidgid a",
        "envdir /etc/a",
        "chpst -u a",
        "softlimit -m 5",
        "openvt -c 2",
        "uclampset -m 5",
        "choom -n 5",
        "prlimit -n5",
        "switch_root /mnt",
        "s6-setuidgid a",
        "s6-envuidgid a",
        "s6-applyuidgid -u 1",
        "su-exec a",
        "gosu a",
        "runuser -u a",
        "sudo -u a",
        "doas -u a",
        "setpriv --nnp",
        "unshare -n",
        "nsenter -t 1 -n",
        "flock /run/x",
        "ip netns exec a",
        "ip vrf exec a",
        "busybox",
        "start-stop-daemon -S -x",
    ] {
        let found = at_console(&format!("{wrapper} /bin/sh"));
        assert_eq!(found, ["high CONSOLE-SHELL"], "{wrapper}");
    }
    for wrapper in ["tcpsvd 0 80", "udpsvd 0 80"] {
        let found = at_console(&format!("{wrapper} /bin/sh"));
        assert_eq!(found, ["high NET-SHELL"], "{wrapper}");
    }
    for alone in [
        "su",
        "su -",
        "runuser",
        "sudo -s",
        "doas -s",
        "script",
        "cttyhack",
        "openvt",
        "chroot /mnt",
        "linux32",
        "unshare",
        "nsenter -t 1 -n",
        "capsh --",
    ] {
        assert_eq!(at_console(alone), ["high CONSOLE-SHELL"], "{alone}");
    }
    for launcher in ["firejail", "newgrp", "run0", "sg", "systemd-run"] {
        assert_eq!(at_console(launcher), ["medium UNCLEAR"], "{launcher}");
    }
    assert_eq!(at_console("su -c telnetd"), ["high CLEAR-TEXT"]);
}

#[test]
fn clear_text_services_and_debug_servers() {
    for (program, expected) in [
        ("telnetd", "high CLEAR-TEXT"),
        ("in.telnetd", "high CLEAR-TEXT"),
        ("utelnetd", "high CLEAR-TEXT"),
        ("ftpd", "medium CLEAR-TEXT"),
        ("vsftpd", "medium CLEAR-TEXT"),
        ("in.tftpd", "medium CLEAR-TEXT"),
        ("in.rshd", "high CLEAR-TEXT"),
        ("in.rlogind", "high CLEAR-TEXT"),
        ("in.rexecd", "high CLEAR-TEXT"),
        ("in.fingerd", "low CLEAR-TEXT"),
        ("gdbserver", "high DEBUG"),
        ("lldb-server", "high DEBUG"),
        ("adbd", "high DEBUG"),
        ("tcf-agent", "high DEBUG"),
        ("frida-server", "high DEBUG"),
        ("openocd", "high DEBUG"),
        ("iperf", "high DEBUG"),
        ("iperf3", "high DEBUG"),
        ("nc", "medium NET-TOOL"),
        ("ncat", "medium NET-TOOL"),
        ("netcat", "medium NET-TOOL"),
        ("nc.traditional", "medium NET-TOOL"),
        ("nc.openbsd", "medium NET-TOOL"),
        ("socat", "medium NET-TOOL"),
    ] {
        assert_eq!(command(&format!("/usr/sbin/{program}")), [expected]);
    }
}

#[test]
fn ports() {
    for (address, expected) in [
        ("ListenStream=21", "medium CLEAR-TEXT"),
        ("ListenStream=23", "high CLEAR-TEXT"),
        ("ListenDatagram=69", "medium CLEAR-TEXT"),
        ("ListenStream=79", "low CLEAR-TEXT"),
        ("ListenStream=512", "high CLEAR-TEXT"),
        ("ListenStream=513", "high CLEAR-TEXT"),
        ("ListenStream=514", "high CLEAR-TEXT"),
        ("ListenStream=7", "low SMALL-SERVICE"),
        ("ListenDatagram=7", "medium SMALL-SERVICE"),
        ("ListenDatagram=9", "medium SMALL-SERVICE"),
        ("ListenDatagram=13", "medium SMALL-SERVICE"),
        ("ListenDatagram=19", "medium SMALL-SERVICE"),
        ("ListenDatagram=37", "medium SMALL-SERVICE"),
    ] {
        assert_eq!(listen(address), ["low LISTEN-ALL", expected], "{address}");
    }
    assert_eq!(listen("ListenDatagram=514"), ["low LISTEN-ALL"]);
}

#[test]
fn logins() {
    for getty in ["getty 115200 ttyS0", "agetty ttyS0", "mingetty tty1", "login", "sulogin"] {
        assert_eq!(at_console(getty), ["info CONSOLE-LOGIN"], "{getty}");
    }
    for getty in [
        "agetty -a root ttyS0",
        "agetty --autologin root ttyS0",
        "mingetty --autologin root tty1",
        "agetty -o '-f root' ttyS0",
        "login -f root",
    ] {
        assert_eq!(at_console(getty), ["high AUTOLOGIN"], "{getty}");
    }
    assert_eq!(
        at_console("getty -n -l /bin/sh 115200 ttyS0"),
        ["high CONSOLE-SHELL"]
    );
    assert_eq!(
        at_console("getty -n -l /usr/bin/x 115200 ttyS0"),
        ["medium LOGIN-PROGRAM"]
    );
    assert_eq!(
        at_console("sulogin --force"),
        ["high SULOGIN-FORCE", "info CONSOLE-LOGIN"]
    );
}

#[test]
fn programs_without_a_finding() {
    for program in [
        "mount", "umount", "swapon", "swapoff", "reboot", "halt", "poweroff", "shutdown", "init",
        "telinit", "sysctl", "hostname", "mkdir", "mkfifo", "mknod", "ln", "rm", "cp", "mv",
        "touch", "chmod", "chown", "cat", "echo", "printf", "logger", "true", "false", "sleep",
        "sync", "date", "hwclock", "stty", "dmesg", "syslogd", "klogd", "kill", "killall", "pkill",
        "insmod", "depmod", "ifconfig", "route", "loadkmap", "loadfont", "setconsole", "test",
        "ip link",
    ] {
        assert!(at_console(program).is_empty(), "{program}");
        assert_eq!(command_from("socket", program), ["info PROGRAM"], "{program}");
    }
    for program in ["mdev -s", "ifup -a", "modprobe x", "udhcpc"] {
        assert_eq!(at_console(program), ["info PROGRAM"], "{program}");
    }
}

#[test]
fn interpreters_and_scripts() {
    for name in [
        "python3.11",
        "micropython",
        "perl",
        "lua5.4",
        "php",
        "node",
        "ruby",
        "tclsh8.6",
        "expect",
        "wish",
    ] {
        let path = format!("/usr/bin/{name}");
        assert_eq!(at_console(&path), ["high CONSOLE-SHELL"], "{name}");
        let script = format!("{path} /usr/lib/x");
        assert_eq!(at_console(&script), ["info SCRIPT"], "{name}");
    }
    assert_eq!(command("/etc/init.d/rcS"), ["info SCRIPT"]);
    assert_eq!(command("/usr/lib/x.sh"), ["info SCRIPT"]);
}

#[test]
fn writable_places() {
    for place in [
        "/tmp",
        "/var/tmp",
        "/var/lock",
        "/usr/tmp",
        "/dev/shm",
        "/dev/mqueue",
        "/run/shm",
        "/run/lock",
    ] {
        let found = command(&format!("{place}/x"));
        assert_eq!(found, ["high WRITABLE", "info PROGRAM"], "{place}");
    }
}
