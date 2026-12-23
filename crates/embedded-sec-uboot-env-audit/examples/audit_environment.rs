//! Audits a synthetic listing as `printenv` prints it. Nothing here comes from a real device.

use embedded_sec_uboot_env_audit::{audit_text, Context, DeviceStage, LinuxAccess};

const LISTING: &str = "\
bootargs=console=ttyS0,115200 root=/dev/mmcblk0p2 rw
bootcmd=run mmcboot || run netboot
bootdelay=3
mmcboot=load mmc 0:1 0x82000000 fitImage && bootm 0x82000000#conf-1
netboot=dhcp; bootm
serverip=192.0.2.10
verify=n
wifi_psk=synthetic-example

Environment size: 244/8188 bytes
";

fn main() {
    let context = Context::new()
        .with_stage(DeviceStage::Production)
        .with_linux_access(LinuxAccess::ReadWrite)
        .with_keyed_autoboot(false);
    let report = audit_text(LISTING.as_bytes(), &context);

    println!(
        "{} variables, boot delay: {:?}",
        report.variables(),
        report.boot_delay()
    );
    for finding in report.findings().iter() {
        println!("{finding}");
    }
    if report.is_incomplete() {
        println!("Some parts were not judged; see the findings above.");
    }
}
