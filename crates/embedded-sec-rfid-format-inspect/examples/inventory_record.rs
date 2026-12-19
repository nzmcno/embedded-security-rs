//! Assess one synthetic Type A activation record as an inventory tool would.
//!
//! On a device the metadata comes from an external ISO/IEC 14443 reader front
//! end. Values here are synthetic. Not executed in the authoring phase.

use embedded_sec_rfid_format_inspect::{assess, Atqa, CascadeLevel, Findings, Sak, TypeAObservation};

fn main() {
    // Double-size UID 04 A1 B2 C3 D4 E5 F6 reported as two cascade levels.
    // BCC1 = 88^04^A1^B2 = 9F; BCC2 = C3^D4^E5^F6 = 04.
    let levels = [
        CascadeLevel::new([0x88, 0x04, 0xA1, 0xB2], 0x9F),
        CascadeLevel::new([0xC3, 0xD4, 0xE5, 0xF6], 0x04),
    ];
    let mut obs = TypeAObservation::new();
    obs.atqa = Some(Atqa::from_u16(0x0044));
    obs.sak = Some(Sak::from_byte(0x00));
    obs.cascade_levels = &levels;

    let mut findings: Findings<16> = Findings::new();
    let summary = assess(&obs, &mut findings);

    if let Some(uid) = summary.uid {
        // Masked for logs: only the manufacturer byte is shown.
        println!("uid: {}", uid.redacted(1));
    }
    println!("family hint (heuristic): {:?}", summary.family_hint);
    for kind in findings.iter() {
        println!(
            "{kind} severity={:?} class={:?} heuristic={}",
            kind.severity(),
            kind.class(),
            kind.is_heuristic()
        );
    }
}
