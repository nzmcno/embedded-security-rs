//! Audits a synthetic service with a drop-in file, and the socket that starts it.
//! A real tool would read the files from the unpacked image.

use embedded_sec_systemd_unit_audit::{
    audit_unit, Activation, ImagePurpose, ProtectionState, Severity, Unit, UnitKind,
};

const SERVICE: &[u8] = b"[Unit]\n\
    Description=Maintenance access\n\
    [Service]\n\
    User=maintenance\n\
    NoNewPrivileges=yes\n\
    ExecStart=/usr/sbin/maintenance --inetd\n\
    StandardInput=socket\n";

const DROP_IN: &[u8] = b"[Service]\n\
    ExecStart=\n\
    ExecStart=-/bin/sh -i\n\
    NoNewPrivileges=no\n";

const SOCKET: &[u8] = b"[Socket]\nListenStream=2323\nAccept=yes\n";

fn main() {
    let service_files = [SERVICE, DROP_IN];
    let socket_files = [SOCKET];
    let units = [
        (
            "service",
            Unit::new(UnitKind::Service, &service_files, Activation::Started),
        ),
        (
            "socket",
            Unit::new(UnitKind::Socket, &socket_files, Activation::Started),
        ),
    ];

    let mut highest = None;
    for (name, unit) in units {
        println!("{name}");
        let report = audit_unit::<64>(&unit, ImagePurpose::Release);
        for finding in report.iter() {
            println!("  {finding}");
        }
        if report.dropped() > 0 {
            println!("  {} more findings", report.dropped());
        }
        for (protection, state) in report.protections().iter() {
            if state != ProtectionState::NotSet {
                println!("  {protection}: {state:?}");
            }
        }
        highest = highest.max(report.highest_severity());
    }
    if highest >= Some(Severity::Medium) {
        println!("Look at these lines before the release. Decide first how you will get in.");
    }
}
