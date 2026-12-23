//! The typical configurations of the README, and its example.

mod common;

use common::{at, found, found_for, version, QUIET};
use embedded_sec_rauc_config_audit::{audit_manifest, Findings};

/// Only what RAUC needs, and two slots.
const SHORT: &str = "\
[system]
compatible=example-board
bootloader=uboot

[keyring]
path=ca.cert.pem

[slot.rootfs.0]
device=/dev/mmcblk0p2
type=ext4
bootname=A

[slot.rootfs.1]
device=/dev/mmcblk0p3
type=ext4
bootname=B
";

#[test]
fn short() {
    assert_eq!(
        found_for(SHORT, version(15, 2)),
        "low SIGNERS-NOT-LIMITED 0, medium NO-REVOCATION-CHECK 0, medium OLDER-BUNDLES 0, \
         medium PLAIN-ALLOWED 0, info STREAMING 0, low STATUS-PER-SLOT 0"
    );
    assert_eq!(
        found_for(SHORT, None),
        "low SIGNERS-NOT-LIMITED 0, medium NO-REVOCATION-CHECK 0, medium OLDER-BUNDLES 0, \
         high PLAIN-ALLOWED 0, info STREAMING 0, low STATUS-PER-SLOT 0"
    );
}

#[test]
fn careful() {
    assert_eq!(
        found_for(QUIET, version(15, 2)),
        "info REVOCATION-LIST-NEEDED 10, info STREAMING 0"
    );
}

/// One system, and a small one for repairs that updates do not touch.
#[test]
fn with_rescue_system() {
    let text = at(&[(18, "[slot.rescue.0]"), (22, "readonly=true")]);
    assert_eq!(
        found_for(&text, version(15, 2)),
        "info REVOCATION-LIST-NEEDED 10, info STREAMING 0, info ONE-SLOT-IN-CLASS 13"
    );
}

#[test]
fn encrypted_with_token() {
    let encryption = "[encryption]\nkey=pkcs11:token=t;object=k?pin-value=0000";
    let text = at(&[(4, "bundle-formats=crypt"), (22, encryption)]);
    assert_eq!(
        found_for(&text, version(15, 2)),
        "medium PIN-IN-TEXT 23, info REVOCATION-LIST-NEEDED 10, info DECRYPTION-KEY 23, \
         info STREAMING 0"
    );
}

#[test]
fn old_manifest() {
    let text = "\
[update]
compatible=example-board
version=2.1

[handler]
filename=install.sh
";
    let findings: Findings<8> = audit_manifest(text.as_bytes(), version(15, 2));
    assert_eq!(
        found(&findings),
        "medium PLAIN-BUNDLE 0, low BUNDLE-HANDLER 6"
    );
}

/// The output that the README shows for `examples/audit_config.rs`.
#[test]
fn example() {
    let text = "\
[system]
compatible=example-board
bootloader=uboot
bundle-formats=+verity
min-bundle-version=2.0

[keyring]
path=/etc/rauc/ca.cert.pem
check-crl=true
check-crl=false

[slot.rootfs.0]
device=/dev/mmcblk0p2
type=ext4
bootname=A

[slot.bootloader.0]
device=/dev/mmcblk0p1
";
    assert_eq!(
        found_for(text, version(14, 0)),
        "medium KEY-REPEATED 10, low SIGNERS-NOT-LIMITED 0, medium NO-REVOCATION-CHECK 10, \
         high PLAIN-ALLOWED 4, info STREAMING 0, low STATUS-PER-SLOT 0, \
         medium ONE-BOOT-SLOT 12, medium WRITTEN-IN-PLACE 17"
    );
}
