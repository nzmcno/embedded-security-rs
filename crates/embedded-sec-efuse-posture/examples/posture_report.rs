//! Prints the posture report for two synthetic BLOCK0 dumps.
//!
//! `cargo run --example posture_report` (not run in the authoring phase).

use embedded_sec_efuse_posture::{decode, decode_le_bytes, Block0, Chip, Field, Severity};

fn main() {
    // Synthetic: factory-fresh chip (no eFuse burned), supplied as 24 bytes.
    let fresh = [0u8; 24];
    match decode_le_bytes(Chip::Esp32S3, &fresh) {
        Ok(posture) => println!("{}", posture.report()),
        Err(e) => eprintln!("decode failed: {e}"),
    }

    // Synthetic: flash encryption enabled (one SPI_BOOT_CRYPT_CNT bit),
    // pad JTAG hard-disabled, secure download mode. Built field by field.
    let block = Block0::ZERO
        .with_field(Field::SpiBootCryptCnt, 0b001)
        .with_field(Field::DisPadJtag, 1)
        .with_field(Field::EnableSecurityDownload, 1)
        .with_field(Field::KeyPurpose0, 4);
    match decode(Chip::Esp32S3, &block) {
        Ok(posture) => {
            let report = posture.report();
            println!("{report}");
            let worst = report.findings().max_severity();
            if worst >= Some(Severity::High) {
                println!("worst severity: {}", worst.map_or("none", Severity::as_str));
            }
        }
        Err(e) => eprintln!("decode failed: {e}"),
    }

    // Other chips are explicitly unsupported.
    if let Err(e) = decode(Chip::Esp32C3, &Block0::ZERO) {
        println!("{e}");
    }
}
