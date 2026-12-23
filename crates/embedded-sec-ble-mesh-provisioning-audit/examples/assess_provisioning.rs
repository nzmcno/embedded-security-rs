//! Assesses a synthetic provisioning exchange, as if copied from the log of
//! the owner's own provisioner, and prints the result.
//!
//! Run later with `cargo run --example assess_provisioning` (not run in the
//! authoring phase).

use embedded_sec_ble_mesh_provisioning_audit::{
    assess, Direction, Findings, Policy, ProvisioningSession,
};

fn main() {
    use Direction::{DeviceToProvisioner as Device, ProvisionerToDevice as Provisioner};

    // Withheld values are filled with one constant per side.
    let mut provisioner_key = [0x11; 65];
    let mut device_key = [0x22; 65];
    provisioner_key[0] = 0x03;
    device_key[0] = 0x03;

    let exchange: [(Direction, &[u8]); 5] = [
        (Provisioner, &[0x00, 0x00]),
        // One element, both algorithms, static OOB, up to 6 digits as output.
        (
            Device,
            &[0x01, 1, 0x00, 0x03, 0, 0x01, 6, 0x00, 0x08, 0, 0, 0],
        ),
        // HMAC-SHA256, key in band, output OOB, numeric, only 4 digits.
        (Provisioner, &[0x02, 1, 0, 2, 3, 4]),
        (Provisioner, &provisioner_key),
        (Device, &device_key),
        // The log ends here.
    ];

    let mut session = ProvisioningSession::new();
    for (direction, bytes) in exchange {
        match session.feed_bytes(direction, bytes) {
            Ok(pdu) => println!("{}: {}", direction.sender(), pdu.pdu_type()),
            Err(error) => println!("{}: {error}", direction.sender()),
        }
    }

    let mut findings = Findings::<32>::new();
    let result = assess(&session.summary(), &Policy::new(), &mut findings);
    println!("protection: {}", result.protection);
    for finding in findings.as_slice() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} findings did not fit", findings.dropped());
    }
}
