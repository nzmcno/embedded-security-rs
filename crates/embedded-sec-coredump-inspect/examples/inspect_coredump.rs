//! Prints the assessment of a core dump image.
//!
//! Usage (later validation phase): `cargo run --example inspect_coredump [-- <file>]`.
//! `<file>` is a dump of the core dump partition of a device you are authorized to examine.
//! Without it, a small synthetic image is used.

use embedded_sec_coredump_inspect::{
    crc32_le, inspect, segments, Context, DeviceStage, FlashProtection,
};

/// Format 0x0102 (CRC-32) for the ESP32-S3 with one 64-byte segment in DRAM and no notes.
fn synthetic_image() -> Vec<u8> {
    let mut image = Vec::new();
    // Header: length (set below), version word, three counts, chip revision.
    for word in [0, 0x0009_0102, 0, 0, 0, 2] {
        image.extend(u32::to_le_bytes(word));
    }
    // ELF header: ELF32, little-endian, ET_CORE, Xtensa, one program header at offset 52.
    image.extend([0x7F, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    for word in [0x005E_0004, 1, 0, 52, 0, 0, 0x0020_0034, 1, 0] {
        image.extend(u32::to_le_bytes(word));
    }
    // Program header: PT_LOAD, offset, address (twice), size (twice), flags, alignment.
    for word in [1, 52 + 32, 0x3FC9_0000, 0x3FC9_0000, 64, 64, 6, 0] {
        image.extend(u32::to_le_bytes(word));
    }
    image.extend([0xA5; 64]);

    let data_len = u32::try_from(image.len() + 4).expect("the image is small");
    image[..4].copy_from_slice(&data_len.to_le_bytes());
    let crc = crc32_le(0, &image);
    image.extend(crc.to_le_bytes());
    image
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let image = match std::env::args_os().nth(1) {
        Some(path) => std::fs::read(path)?,
        None => synthetic_image(),
    };
    // State here what you know about the device.
    let context = Context::new()
        .with_device_stage(DeviceStage::Production)
        .with_flash_protection(FlashProtection::EncryptionDisabled);

    let report = inspect(&image, &context)?;
    println!("posture:       {:?}", report.posture);
    println!("may disclose:  {}", report.may_disclose());
    println!("integrity:     {:?}", report.integrity);
    println!("tasks:         {}", report.task_count());
    println!("crashed task:  {:x?}", report.crashed_task);
    println!("captured RAM:  {} bytes", report.memory.captured_bytes);
    if let Some(hash) = report.app_hash {
        println!("application:   {hash}");
    }
    for segment in segments(&image, &context).into_iter().flatten() {
        println!(
            "segment {:3}: {:#010x} {:8} bytes  {:?} {:?} {:?}",
            segment.index,
            segment.address,
            segment.file_size,
            segment.kind,
            segment.memory,
            segment.role
        );
    }
    for finding in &report.findings {
        println!("[{:?}] {finding}", finding.severity());
    }
    Ok(())
}
