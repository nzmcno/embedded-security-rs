//! Prints an inventory of a synthetic signature sector. In real use the
//! bytes come from an image file or a flash dump the operator is authorised
//! to read. No signature is verified.
//!
//! Not executed in the authoring phase.

use embedded_sec_secure_boot_block::{
    crc32_iso_hdlc, SignatureSector, Slot, BLOCK_LEN, CRC_COVERED_LEN, SECTOR_LEN,
};

fn synthetic_sector() -> Vec<u8> {
    let mut s = vec![0xFFu8; SECTOR_LEN];
    let b = &mut s[..BLOCK_LEN];
    b.fill(0);
    b[0] = 0xE7;
    b[1] = 0x02;
    b[4..36].fill(0xAB); // synthetic image digest
    b[420..424].copy_from_slice(&65_537u32.to_le_bytes());
    let crc = crc32_iso_hdlc(&b[..CRC_COVERED_LEN]);
    b[1196..1200].copy_from_slice(&crc.to_le_bytes());
    s
}

fn main() {
    let bytes = synthetic_sector();
    let sector = match SignatureSector::parse(&bytes) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("not a signature sector: {e}");
            return;
        }
    };
    for (i, slot) in sector.slots().iter().enumerate() {
        match slot {
            Slot::Valid(b) => {
                print!("slot {i}: well-formed RSA block, e={}, image digest ", b.rsa_exponent());
                for byte in b.image_digest() {
                    print!("{byte:02x}");
                }
                println!(" (NOT verified)");
            }
            Slot::Erased => println!("slot {i}: erased"),
            Slot::Invalid(e) => println!("slot {i}: invalid ({e})"),
            // `Slot` is `#[non_exhaustive]`; future states land here.
            _ => println!("slot {i}: unrecognised slot state"),
        }
    }
    println!("trailing padding erased: {:?}", sector.trailing_padding_is_erased());
}
