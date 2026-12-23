//! Prints the assessment of an MCUboot image.
//!
//! Usage (later validation phase): `cargo run --example inspect_mcuboot [-- <file>]`.
//! `<file>` is an image or the dump of a slot of a device you are authorized to examine. Without
//! it, a small synthetic image with a hash and no signature is used.

use embedded_sec_mcuboot_inspect::{inspect, tlvs, Context, Signing};

/// Header, 64 bytes of code, and a TLV area with one SHA-256 record of constant bytes.
fn synthetic_image() -> Vec<u8> {
    let mut image = Vec::new();
    // Magic, load address, header size 32 and protected size 0, image size, flags.
    for word in [0x96F3_B83D, 0, 32, 64, 0] {
        image.extend(u32::to_le_bytes(word));
    }
    image.extend([1, 0, 0, 0, 0, 0, 0, 0]); // version 1.0.0+0
    image.extend([0; 4]); // padding
    image.extend([0xA5; 64]);
    image.extend([0x07, 0x69, 40, 0]); // info header: 4 + 4 + 32 bytes
    image.extend([0x10, 0x00, 32, 0]); // SHA-256 record
    image.extend([0x5A; 32]);
    image
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let image = match std::env::args_os().nth(1) {
        Some(path) => std::fs::read(path)?,
        None => synthetic_image(),
    };
    // State here what you know: kind of input, slot size and role, update mode, alignment.
    let context = Context::new();

    let report = inspect(&image, &context)?;
    println!("content:   {:?}", report.content);
    if let Some(header) = report.header {
        println!("version:   {}", header.version);
        println!("flags:     {:?}", header.flags);
    }
    println!(
        "signature: {}",
        match report.signing {
            Signing::SignaturePresent => "present, NOT verified",
            Signing::HashOnly => "none, only a hash",
            Signing::Unsigned => "none",
            _ => "not known",
        }
    );
    println!("trailer:   {:?}", report.trailer);
    println!("next boot: {:?}", report.next_boot);
    for tlv in tlvs(&image, &context).into_iter().flatten() {
        println!(
            "record at {:#x}: {:?}, {:?}, {} bytes",
            tlv.offset, tlv.kind, tlv.area, tlv.len
        );
    }
    for finding in &report.findings {
        println!("[{:?}] {finding}", finding.severity());
    }
    Ok(())
}
