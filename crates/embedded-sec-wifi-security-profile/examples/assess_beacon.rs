//! Assess a synthetic WPA3-Personal transition-mode beacon.
//!
//! Host-only example (uses `std` for printing). Not executed in this phase.

use embedded_sec_wifi_security_profile::{assess, SecurityPolicy};

fn main() {
    // Capability Information: ESS (bit 0) + Privacy (bit 4).
    let capability_info = u16::from_le_bytes([0x11, 0x00]);
    let ies: [u8; 31] = [
        0x00, 0x03, b'l', b'a', b'b', // SSID "lab" (synthetic)
        0x30, 0x18, // RSN element, 24 octets
        0x01, 0x00, // version 1
        0x00, 0x0f, 0xac, 0x04, // group CCMP-128
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, // 1 pairwise: CCMP-128
        0x02, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x00, 0x0f, 0xac, 0x08, // AKMs: PSK, SAE
        0x80, 0x00, // RSN capabilities: MFPC
    ];

    let assessment = assess::<8>(capability_info, &ies, &SecurityPolicy::recommended());
    println!("profile: {}", assessment.profile());
    for finding in assessment.findings() {
        println!("  {finding}");
    }
    if let Some(rsne) = assessment.rsne() {
        if let Some(akms) = rsne.akm_suites {
            for akm in akms.iter() {
                println!("  AKM: {akm}");
            }
        }
    }
}
