//! Builds a small synthetic ESP32-S3 image in memory, parses it and prints findings.
//!
//! Host example (uses `std`); the library itself is `no_std`. Not executed in the
//! authoring phase.

use embedded_sec_firmware_metadata::{assess, parse_image, FindingList, ImagePolicy};

fn synthetic_image() -> Vec<u8> {
    // Application descriptor (256 bytes) as the first segment's data.
    let mut desc = vec![0u8; 256];
    desc[0..4].copy_from_slice(&0xABCD_5432u32.to_le_bytes());
    desc[4..8].copy_from_slice(&1u32.to_le_bytes()); // secure_version
    desc[16..21].copy_from_slice(b"0.1.0");
    desc[48..55].copy_from_slice(b"example");

    let code = [0u8; 16];
    let segments: [(u32, &[u8]); 2] = [(0x3C00_0020, desc.as_slice()), (0x4037_0000, &code[..])];

    let mut img = vec![0xE9, 2, 2, 0x2F];
    img.extend_from_slice(&0x4037_0000u32.to_le_bytes());
    img.extend_from_slice(&[0xEE, 0, 0, 0]);
    img.extend_from_slice(&9u16.to_le_bytes()); // ESP32-S3
    img.push(0);
    img.extend_from_slice(&0u16.to_le_bytes());
    img.extend_from_slice(&99u16.to_le_bytes());
    img.extend_from_slice(&[0, 0, 0, 0, 0]); // reserved + hash_appended = 0

    let mut checksum = 0xEFu8;
    for (addr, data) in segments {
        img.extend_from_slice(&addr.to_le_bytes());
        img.extend_from_slice(&(data.len() as u32).to_le_bytes());
        img.extend_from_slice(data);
        checksum = data.iter().fold(checksum, |a, b| a ^ b);
    }
    while (img.len() + 1) % 16 != 0 {
        img.push(0);
    }
    img.push(checksum);
    img
}

fn main() {
    let bytes = synthetic_image();
    let image = match parse_image(&bytes) {
        Ok(i) => i,
        Err(e) => {
            println!("structural error: {e}");
            return;
        }
    };
    println!("chip: {:?}, segments: {}", image.header().chip_id, image.segments().len());
    if let Ok(desc) = image.app_descriptor() {
        println!(
            "project: {:?}, version: {:?}, secure_version: {}",
            desc.project_name.value(),
            desc.version.value(),
            desc.secure_version
        );
    }

    let policy = ImagePolicy::esp32s3().with_min_secure_version(2);
    let mut findings = FindingList::<16>::new();
    assess(&image, &policy, image.unchecked_hash_status(), |f| {
        findings.push(f);
    });
    for f in findings.iter() {
        println!("[{:?}] {f}", f.severity());
    }
}
