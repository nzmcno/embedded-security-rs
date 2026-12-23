//! Audits two short synthetic files. A real tool would read them from the unpacked image.

use embedded_sec_sysctl_config_audit::{
    audit_sysctl, ConfigFile, DeviceRole, Place, Severity, Tool,
};

const VENDOR: &[u8] = b"net.ipv4.ip_forward = 1\n\
    net.ipv4.conf.all.rp_filter = 1\n\
    kernel.sysrq = 0\n";

const LOCAL: &[u8] = b"# left over from tests\n\
    kernel.sysrq = 1\n\
    net.ipv4.conf.wan0.accept_source_route = 1\n";

fn main() {
    let files = [
        ConfigFile::new(Place::UsrLib, b"10-gateway.conf", VENDOR),
        ConfigFile::new(Place::Etc, b"90-local.conf", LOCAL),
    ];

    let report = audit_sysctl::<64>(&files, Tool::SystemdSysctl, DeviceRole::Router);
    for finding in report.iter() {
        println!("{finding}");
    }
    if report.dropped() > 0 {
        println!("{} more findings", report.dropped());
    }
    println!("Not in the files, so unknown:");
    for setting in report.missing().iter() {
        println!("  {setting}");
    }
    if report.highest_severity() >= Some(Severity::Medium) {
        println!("Look at these lines before the release.");
    }
}
