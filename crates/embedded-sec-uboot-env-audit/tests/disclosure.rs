//! No value of the input may appear in any output.

mod common;

use common::*;
use embedded_sec_uboot_env_audit::{audit_image, inspect_image, Context, Report, Variables};

const SECRET: &str = "SYNTHETIC";

fn check(report: &Report<'_>) {
    assert!(report.findings().len() >= 3);
    let mut output = format!("{report:?}");
    for finding in report.findings().iter() {
        output += &format!("{finding}\n");
    }
    assert!(!output.contains(SECRET), "{output}");
}

const ENTRIES: [&str; 14] = [
    "wifi_psk=SYNTHETIC-1",
    "bootstopkey=SYNTHETIC-2",
    "bootstopkeysha256=SYNTHETIC-3",
    "serverip=SYNTHETIC-4",
    "bootdelay=SYNTHETIC-5",
    "verify=SYNTHETIC-6",
    "stdin=SYNTHETIC-7,nc",
    "boot_targets=SYNTHETIC usb0 ${SYNTHETIC}",
    "preboot=SYNTHETICCMD; run SYNTHETICRUN; ${SYNTHETICREF}",
    "bootcmd=setenv SYNTHETICSET dhcp; setenv api_token SYNTHETIC-8; run SYNTHETICSET",
    "altbootcmd=wget http://user:SYNTHETIC@192.0.2.1/x; load SYNTHETIC 0; bootm SYNTHETIC:x",
    "bootargs=init=/SYNTHETIC/sh SYNTHETICPARAM=1 psk=SYNTHETIC-9 root=/dev/SYNTHETIC rw",
    "blob=http://user:SYNTHETIC@192.0.2.1/",
    "SYNTHETIC without equals sign",
];

#[test]
fn image_report_shows_no_value() {
    let size = 2048;
    let data = raw_block(None, &body(&ENTRIES), size);
    let layout = single().with_size(size);
    let image = inspect_image(&data, None, &layout).unwrap();
    assert!(!format!("{image:?}").contains(SECRET));
    check(&audit_image(&image, &Context::new()));

    // The same with a damaged CRC.
    let mut data = data;
    data[0] ^= 1;
    let image = inspect_image(&data, None, &layout).unwrap();
    assert!(!format!("{image:?}").contains(SECRET));
    check(&audit_image(&image, &Context::new()));
}

#[test]
fn text_report_shows_no_value() {
    let text = ENTRIES.join("\n");
    check(&audit(&text));
    assert!(!format!("{:?}", Variables::from_text(text.as_bytes())).contains(SECRET));

    // The last line of a Base64 text looks like a variable name.
    let text = "wifi_psk=\nblob=AAAA\nSYNTHETICAAA=\nSYNTHETICAA==\nbootcmd=dhcp\nverify=n\n";
    check(&audit(text));
}
