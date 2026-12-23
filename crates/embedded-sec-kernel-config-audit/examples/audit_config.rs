//! Audits a synthetic configuration of an embedded kernel.

use embedded_sec_kernel_config_audit::{audit_config, Context, DeviceStage, Severity};

const CONFIG: &str = "\
#
# Automatically generated file; DO NOT EDIT.
# Linux/arm64 6.12.0 Kernel Configuration
#
CONFIG_ARM64=y
CONFIG_MODULES=y
# CONFIG_MODULE_SIG is not set
CONFIG_NET=y
CONFIG_CMDLINE=\"console=ttyS0,115200 nokaslr\"
CONFIG_CMDLINE_FROM_BOOTLOADER=y
CONFIG_DEVMEM=y
# CONFIG_STRICT_DEVMEM is not set
CONFIG_DEBUG_KERNEL=y
CONFIG_MAGIC_SYSRQ=y
CONFIG_MAGIC_SYSRQ_DEFAULT_ENABLE=0x1
# end of Kernel hacking
";

fn main() {
    let context = Context::new().with_stage(DeviceStage::Production);
    let report = audit_config::<64>(CONFIG.as_bytes(), &context);

    for finding in report.iter() {
        println!("{finding}");
    }
    if report.dropped() > 0 {
        println!("{} more findings", report.dropped());
    }
    if report.is_incomplete() {
        println!("Some options could not be judged.");
    }
    if report.highest_severity() >= Some(Severity::Medium) {
        println!("Try changes on a development unit that you can recover.");
    }
}
