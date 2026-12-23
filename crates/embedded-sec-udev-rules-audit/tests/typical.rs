//! Typical files of the README. All are synthetic.

mod common;

use common::check;

/// A device with GPIO, a sensor on USB and a watchdog, with a group of its own.
const CAREFUL: &str = r#"# Devices of the sensor service.
ACTION=="remove", GOTO="sensor_end"
SUBSYSTEM=="gpio", GROUP="sensor", MODE="0660"
SUBSYSTEM=="tty", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="0001", GROUP="sensor", MODE="0660", SYMLINK+="sensor-%n"
KERNEL=="watchdog*", OWNER="root", GROUP="root", MODE="0600"
LABEL="sensor_end"
"#;

/// The same device, made to work quickly.
const OPEN: &str = r#"KERNEL=="mem", MODE="0666"
SUBSYSTEM=="gpio", MODE="0666"
SUBSYSTEM=="usb", MODE="0666"
KERNEL=="ttyUSB*", MODE="0666"
"#;

/// Mounts media, and puts their label into a shell.
const MOUNTING: &str = r#"KERNEL!="sd[a-z][0-9]", GOTO="end"
ACTION=="add", RUN+="/bin/sh -c 'mkdir -p /media/$env{ID_FS_LABEL}; mount /dev/%k /media/$env{ID_FS_LABEL}'"
ACTION=="add", RUN+="/usr/local/bin/log-disk.sh $attr{device/model}"
LABEL="end"
"#;

/// Written for protection, but none of its rules works.
const WITHOUT_EFFECT: &str = r#"KERNEL=="mem", MODE=="0600"
SUBSYSTEM=="usb", ATTR{authorized}=0
SUBSYSTEM!="block", GOTO="storage_end"
KERNEL=="sd*", OPTIONS+="ignore_device"
LABEL="storage-end"
"#;

#[test]
fn careful() {
    assert_eq!(check(CAREFUL), "");
}

#[test]
fn open() {
    assert_eq!(
        check(OPEN),
        "high WRITABLE-BY-ALL(Memory) 1, medium WRITABLE-BY-ALL(Gpio) 2, \
         high WRITABLE-BY-ALL(Usb) 3, medium WRITABLE-BY-ALL(Serial) 4"
    );
}

#[test]
fn mounting() {
    assert_eq!(
        check(MOUNTING),
        "info SHELL 2, low TEXT-IN-SHELL(Cleaned) 2, medium MOUNT 2, \
         info SCRIPT 3, low TEXT-IN-ARGUMENT(Device) 3"
    );
}

#[test]
fn without_effect() {
    assert_eq!(
        check(WITHOUT_EFFECT),
        "medium OPERATOR-WRONG 1, medium RULE-BROKEN 2, medium LABEL-MISSING 3, \
         medium OPTION-REMOVED 4"
    );
}
