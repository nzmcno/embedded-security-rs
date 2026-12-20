//! Verifies a supplied, authorised image file whose signature sector starts at
//! a known offset (a multiple of 4096 — e.g. found with a firmware-metadata
//! tool), optionally against an eFuse key digest supplied as hex.
//!
//! ```text
//! cargo run --example verify_dump -- <image.bin> <sector_offset> [efuse_digest_hex]
//! ```
//!
//! Without an eFuse digest the output only says whether each slot is signed by
//! the key *it contains* — that is not a trust decision.

use std::process::ExitCode;

use embedded_sec_secure_boot_verify::{
    image_digest, key_digest, verify_prehashed, verify_sector_prehashed, VerifyOptions,
    BLOCK_LEN, SIGNATURE_AREA_LEN,
};

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let (Some(path), Some(offset)) = (args.get(1), args.get(2)) else {
        eprintln!("usage: verify_dump <image.bin> <sector_offset> [efuse_digest_hex]");
        return ExitCode::from(2);
    };
    let Ok(offset) = offset.parse::<usize>() else {
        eprintln!("sector_offset must be a decimal byte offset");
        return ExitCode::from(2);
    };
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return ExitCode::from(2);
        }
    };
    let (Some(image), Some(sector)) = (data.get(..offset), data.get(offset..)) else {
        eprintln!("offset {offset} is beyond the end of the file ({} bytes)", data.len());
        return ExitCode::from(2);
    };
    if sector.len() < SIGNATURE_AREA_LEN {
        eprintln!("signature sector truncated: {} bytes", sector.len());
        return ExitCode::from(2);
    }

    let opts = VerifyOptions::default();
    let digest = image_digest(image);
    println!("image digest: {}", to_hex(&digest));

    for (slot, chunk) in sector.chunks_exact(BLOCK_LEN).take(3).enumerate() {
        let Ok(block) = <&[u8; BLOCK_LEN]>::try_from(chunk) else {
            continue;
        };
        match key_digest(block) {
            Ok(kd) => println!("slot {slot}: key digest {}", to_hex(&kd)),
            Err(e) => {
                println!("slot {slot}: not a valid block ({e})");
                continue;
            }
        }
        match verify_prehashed(&digest, block, &opts) {
            Ok(v) => println!("slot {slot}: {} signature valid for the key in the block", v.scheme),
            Err(e) => println!("slot {slot}: verification failed ({e})"),
        }
    }

    let Some(efuse_hex) = args.get(3) else {
        println!("no eFuse digest given: trust not evaluated");
        return ExitCode::SUCCESS;
    };
    let Some(efuse) = parse_hex32(efuse_hex) else {
        eprintln!("efuse digest must be 64 hex characters");
        return ExitCode::from(2);
    };
    match verify_sector_prehashed(&digest, sector, &[efuse], &opts) {
        Ok(found) => {
            println!("TRUSTED: slot {} verifies with the eFuse key", found.slot);
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("NOT TRUSTED: {e}");
            ExitCode::from(1)
        }
    }
}
