//! `MODE`, `OWNER`, `GROUP`, tags, and `chmod`.

mod common;

use common::{check, check_each};

#[test]
fn open_devices() {
    check_each(&[
        (r#"KERNEL=="mem", MODE="0666""#, "high WRITABLE-BY-ALL(Memory)"),
        (r#"KERNEL=="mem", MODE="0644""#, "high READABLE-BY-ALL(Memory)"),
        (r#"KERNEL=="mem", GROUP="kmem", MODE="0640""#, ""),
        (r#"SUBSYSTEM=="block", MODE="0666""#, "high WRITABLE-BY-ALL(Storage)"),
        (r#"KERNEL=="event*", MODE="0644""#, "high READABLE-BY-ALL(Input)"),
        (r#"KERNEL=="hidraw*", MODE="0666""#, "high WRITABLE-BY-ALL(RawInput)"),
        (r#"KERNEL=="uinput", MODE="0666""#, "high WRITABLE-BY-ALL(VirtualInput)"),
        (r#"KERNEL=="uinput", MODE="0644""#, "medium READABLE-BY-ALL(VirtualInput)"),
        (r#"KERNEL=="uio0", MODE="0666""#, "high WRITABLE-BY-ALL(DirectAccess)"),
        (r#"KERNEL=="tty1", MODE="0622""#, "medium WRITABLE-BY-ALL(Console)"),
        (r#"KERNEL=="tty1", MODE="0644""#, "high READABLE-BY-ALL(Console)"),
        (r#"KERNEL=="ttyUSB*", MODE="0666""#, "medium WRITABLE-BY-ALL(Serial)"),
        (r#"KERNEL=="watchdog", MODE="0666""#, "medium WRITABLE-BY-ALL(Watchdog)"),
        (r#"KERNEL=="i2c-1", MODE="0666""#, "medium WRITABLE-BY-ALL(I2c)"),
        (r#"KERNEL=="spidev0.0", MODE="0666""#, "medium WRITABLE-BY-ALL(Spi)"),
        (r#"KERNEL=="tpm0", MODE="0666""#, "medium WRITABLE-BY-ALL(SecurityChip)"),
        (r#"KERNEL=="video0", MODE="0644""#, "medium READABLE-BY-ALL(Video)"),
        (r#"SUBSYSTEM=="sound", MODE="0666""#, "medium WRITABLE-BY-ALL(Sound)"),
        (r#"KERNEL=="fb0", MODE="0666""#, "medium WRITABLE-BY-ALL(Display)"),
        (r#"SUBSYSTEM=="gpio", MODE="0666""#, "medium WRITABLE-BY-ALL(Gpio)"),
        (r#"SUBSYSTEM=="gpio", MODE="0664""#, "low READABLE-BY-ALL(Gpio)"),
        (r#"KERNEL=="ptp0", MODE="0664""#, "info READABLE-BY-ALL(Clock)"),
        (r#"KERNEL=="rfkill", MODE="0666""#, "low WRITABLE-BY-ALL(RadioSwitch)"),
        (r#"KERNEL=="null", MODE="0666""#, "info WRITABLE-BY-ALL(UsuallyOpen)"),
        (r#"KERNEL=="kvm", MODE="0666""#, "info WRITABLE-BY-ALL(UsuallyOpen)"),
        (r#"MODE="0666""#, "high WRITABLE-BY-ALL(AllDevices)"),
        (r#"ENV{X}=="1", MODE="0666""#, "medium WRITABLE-BY-ALL(Unknown)"),
        (r#"KERNEL=="own0", MODE="0644""#, "low READABLE-BY-ALL(Unknown)"),
    ]);
}

#[test]
fn certain_devices_are_less_serious() {
    check_each(&[
        (r#"SUBSYSTEM=="usb", MODE="0666""#, "high WRITABLE-BY-ALL(Usb)"),
        (r#"SUBSYSTEM=="usb", MODE="0664""#, "info READABLE-BY-ALL(Usb)"),
        (
            r#"SUBSYSTEM=="usb", ATTR{idVendor}=="1209", MODE="0666""#,
            "medium WRITABLE-BY-ALL(Usb)",
        ),
        (
            r#"KERNEL=="event*", ATTRS{name}=="own", MODE="0644""#,
            "medium READABLE-BY-ALL(Input)",
        ),
        (
            r#"SUBSYSTEM=="block", ENV{ID_SERIAL}=="own", MODE="0644""#,
            "high READABLE-BY-ALL(Storage)",
        ),
        // These conditions name no certain device.
        (
            r#"SUBSYSTEM=="hidraw", DRIVERS=="own", MODE="0666""#,
            "high WRITABLE-BY-ALL(RawInput)",
        ),
        (
            r#"KERNEL=="hidraw*", ATTRS{idVendor}=="?*", MODE="0666""#,
            "high WRITABLE-BY-ALL(RawInput)",
        ),
        (
            r#"KERNEL=="event*", ENV{ID_INPUT_JOYSTICK}=="1", MODE="0666""#,
            "medium WRITABLE-BY-ALL(Input)",
        ),
        // Nor do these restrict anything.
        (r#"KERNELS=="?*", MODE="0666""#, "high WRITABLE-BY-ALL(AllDevices)"),
        (r#"TEST=="/etc/own", MODE="0666""#, "high WRITABLE-BY-ALL(AllDevices)"),
        // The subsystem says enough about an unusual name.
        (
            r#"SUBSYSTEM=="block", KERNEL=="own0", MODE="0644""#,
            "high READABLE-BY-ALL(Storage)",
        ),
        (
            r#"ENV{DEVNAME}=="/dev/input/event*", MODE="0644""#,
            "high READABLE-BY-ALL(Input)",
        ),
    ]);
}

#[test]
fn values_of_mode() {
    check_each(&[
        (r#"KERNEL=="ttyS0", MODE="0668""#, "medium VALUE-WRONG"),
        (r#"KERNEL=="ttyS0", MODE="u=rw""#, "medium VALUE-WRONG"),
        (r#"KERNEL=="ttyS0", MODE="$env{M}""#, "medium VALUE-UNCLEAR"),
        (r#"KERNEL=="ttyS0", MODE="4660""#, "low MODE-ODD"),
        (
            r#"KERNEL=="ttyS0", MODE="777""#,
            "low MODE-ODD, medium WRITABLE-BY-ALL(Serial)",
        ),
        (
            r#"KERNEL=="ttyS0", MODE:="0666""#,
            "medium WRITABLE-BY-ALL(Serial), low OPEN-FINAL",
        ),
        (r#"KERNEL=="null", MODE:="0666""#, "info WRITABLE-BY-ALL(UsuallyOpen)"),
        // udev ignores it, but it was meant.
        (
            r#"KERNEL=="mem", MODE=="0666""#,
            "medium OPERATOR-WRONG, high WRITABLE-BY-ALL(Memory)",
        ),
        // The last one counts. Both are judged.
        (
            r#"KERNEL=="mem", MODE="0600", MODE="0666""#,
            "high WRITABLE-BY-ALL(Memory)",
        ),
        (r#"ACTION=="remove", MODE="0666""#, "low NO-EFFECT-ON-REMOVE"),
    ]);
}

#[test]
fn static_nodes() {
    check_each(&[
        (
            r#"KERNEL=="fuse", MODE="0666", OPTIONS+="static_node=fuse""#,
            "info WRITABLE-BY-ALL(UsuallyOpen)",
        ),
        (
            r#"KERNEL=="fuse", MODE="0666", OPTIONS+="static_node=mem""#,
            "info WRITABLE-BY-ALL(UsuallyOpen), high WRITABLE-BY-ALL(Memory)",
        ),
        (
            r#"KERNEL=="tun", MODE="0666", OPTIONS+="static_node=net/tun""#,
            "info WRITABLE-BY-ALL(UsuallyOpen)",
        ),
        // They are set up at the start, whatever the conditions say.
        (
            r#"ACTION=="remove", MODE="0666", OPTIONS+="static_node=mem""#,
            "high WRITABLE-BY-ALL(Memory)",
        ),
        (
            r#"KERNEL=="fuse", TAG+="uaccess", OPTIONS+="static_node=uinput""#,
            "info USER-ACCESS(UsuallyOpen), low USER-ACCESS(VirtualInput)",
        ),
        // One certain device, and all of the kind.
        (
            r#"KERNEL=="event*", ATTRS{name}=="own", MODE="0666", OPTIONS+="static_node=input/event0""#,
            "medium WRITABLE-BY-ALL(Input), high WRITABLE-BY-ALL(Input)",
        ),
    ]);
}

#[test]
fn accounts() {
    check_each(&[
        (r#"KERNEL=="sda", GROUP="disk""#, ""),
        (r#"KERNEL=="uinput", GROUP="input""#, ""),
        (r#"KERNEL=="mem", OWNER="root", GROUP="0""#, ""),
        (r#"KERNEL=="ttyS0", GROUP="own""#, ""),
        (r#"KERNEL=="sda", GROUP="users""#, "medium BROAD-GROUP(Storage)"),
        (r#"KERNEL=="ttyUSB0", GROUP="users""#, "low BROAD-GROUP(Serial)"),
        (r#"KERNEL=="ttyUSB0", GROUP="100""#, "low BROAD-GROUP(Serial)"),
        (r#"KERNEL=="ttyUSB0", GROUP="users", MODE="0600""#, ""),
        (r#"KERNEL=="null", GROUP="users""#, ""),
        (
            r#"SUBSYSTEM=="usb", ATTR{idVendor}=="1209", GROUP="plugdev", MODE="0660""#,
            "low BROAD-GROUP(Usb)",
        ),
        (r#"KERNEL=="mem", OWNER="nobody""#, "medium SHARED-ACCOUNT(Memory)"),
        (r#"KERNEL=="rtc0", GROUP="nogroup""#, "low SHARED-ACCOUNT(Clock)"),
        (r#"KERNEL=="rfkill", GROUP="65534""#, "low SHARED-ACCOUNT(RadioSwitch)"),
        (r#"KERNEL=="mem", GROUP="own""#, "medium UNUSUAL-ACCOUNT(Memory)"),
        (r#"KERNEL=="sda", OWNER="disk""#, "low UNUSUAL-ACCOUNT(Storage)"),
        (r#"GROUP="own""#, "medium UNUSUAL-ACCOUNT(AllDevices)"),
        (r#"KERNEL=="ttyS0", OWNER="1000""#, "low NON-SYSTEM-ACCOUNT"),
        (
            r#"KERNEL=="sda", GROUP="1000""#,
            "low UNUSUAL-ACCOUNT(Storage), low NON-SYSTEM-ACCOUNT",
        ),
        (r#"KERNEL=="ttyS0", GROUP="$env{X}""#, "medium VALUE-UNCLEAR"),
        (r#"KERNEL=="ttyS0", GROUP="""#, "medium VALUE-WRONG"),
    ]);
}

#[test]
fn tags() {
    check_each(&[
        (r#"KERNEL=="sda", TAG+="uaccess""#, "low USER-ACCESS(Storage)"),
        (
            r#"KERNEL=="hidraw*", ATTRS{idVendor}=="1209", TAG+="uaccess""#,
            "info USER-ACCESS(RawInput)",
        ),
        (r#"KERNEL=="video0", TAG+="xaccess""#, "info USER-ACCESS(Video)"),
        (r#"KERNEL=="video0", TAG-="uaccess""#, ""),
        (r#"KERNEL=="video0", TAG=="uaccess", ENV{A}="b""#, ""),
        (r#"KERNEL=="sda", TAG+="systemd""#, ""),
    ]);
}

#[test]
fn opened_again() {
    let text = "KERNEL==\"mem\", MODE=\"0600\"
SUBSYSTEM==\"block\", MODE=\"0666\"
SUBSYSTEM==\"mem\", MODE=\"0666\"
";
    assert_eq!(
        check(text),
        "high WRITABLE-BY-ALL(Storage) 2, high WRITABLE-BY-ALL(Memory) 3>1"
    );
}

#[test]
fn permissions_by_programs() {
    check_each(&[
        (
            r#"KERNEL=="ttyS0", RUN+="/bin/chmod 666 /dev/%k""#,
            "medium WRITABLE-BY-ALL(Serial)",
        ),
        (r#"RUN+="/bin/chmod 0666 /dev/mem""#, "high WRITABLE-BY-ALL(Memory)"),
        (
            r#"SUBSYSTEM=="gpio", RUN+="/bin/chmod -R a+rw /sys/class/gpio""#,
            "medium WRITABLE-BY-ALL(Gpio)",
        ),
        (
            r#"SUBSYSTEM=="gpio", RUN+="/bin/sh -c 'chmod o+w /sys$$DEVPATH/value'""#,
            "info SHELL, medium WRITABLE-BY-ALL(Gpio)",
        ),
        (
            r#"RUN+="/bin/chmod 4777 /srv/own""#,
            "low MODE-ODD, medium WRITABLE-BY-ALL(Unknown)",
        ),
        (r#"RUN+="/bin/chmod 0660 /dev/mem""#, "info PERMISSIONS-BY-PROGRAM"),
        (r#"RUN+="/bin/chmod o=u /dev/mem""#, "medium VALUE-UNCLEAR"),
        (r#"RUN+="/bin/chown own /dev/mem""#, "info PERMISSIONS-BY-PROGRAM"),
        (
            r#"RUN+="/bin/chmod -R a+rX /dev/input""#,
            "high READABLE-BY-ALL(Input)",
        ),
        (r#"RUN+="/bin/chmod -R 666 /dev""#, "high WRITABLE-BY-ALL(AllDevices)"),
        (r#"RUN+="/bin/chmod 666 //dev/mem""#, "high WRITABLE-BY-ALL(Memory)"),
        (
            r#"RUN+="/bin/chmod u+s /srv/own""#,
            "low MODE-ODD, info PERMISSIONS-BY-PROGRAM",
        ),
    ]);
}
