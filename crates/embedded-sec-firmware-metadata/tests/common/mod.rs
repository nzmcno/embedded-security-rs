//! Synthetic image builder shared by integration tests. All fixtures are synthetic.
#![allow(dead_code)]

use sha2::{Digest, Sha256};

/// Builder for a synthetic ESP application image.
pub struct ImageBuilder {
    pub chip_id: u16,
    pub spi_mode: u8,
    pub speed_size: u8,
    pub entry: u32,
    pub min_rev_full: u16,
    pub max_rev_full: u16,
    pub hash_flag: u8,
    pub segments: Vec<(u32, Vec<u8>)>,
    pub corrupt_checksum: bool,
    pub corrupt_hash: bool,
    pub trailing: Vec<u8>,
}

impl ImageBuilder {
    /// ESP32-S3, DIO, 4 MB / DIV_1, no hash, no segments.
    pub fn new() -> Self {
        Self {
            chip_id: 9,
            spi_mode: 2,
            speed_size: (2 << 4) | 0x0F,
            entry: 0x4037_5000,
            min_rev_full: 0,
            max_rev_full: 99,
            hash_flag: 0,
            segments: Vec::new(),
            corrupt_checksum: false,
            corrupt_hash: false,
            trailing: Vec::new(),
        }
    }

    pub fn segment(mut self, load_addr: u32, data: Vec<u8>) -> Self {
        self.segments.push((load_addr, data));
        self
    }

    pub fn with_hash(mut self) -> Self {
        self.hash_flag = 1;
        self
    }

    /// Serialises the image following the documented layout.
    pub fn build(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0xE9);
        out.push(u8::try_from(self.segments.len()).unwrap());
        out.push(self.spi_mode);
        out.push(self.speed_size);
        out.extend_from_slice(&self.entry.to_le_bytes());
        out.push(0xEE); // wp pin disabled
        out.extend_from_slice(&[0, 0, 0]);
        out.extend_from_slice(&self.chip_id.to_le_bytes());
        out.push(0);
        out.extend_from_slice(&self.min_rev_full.to_le_bytes());
        out.extend_from_slice(&self.max_rev_full.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.push(self.hash_flag);
        assert_eq!(out.len(), 24);

        let mut checksum = 0xEFu8;
        for (addr, data) in &self.segments {
            out.extend_from_slice(&addr.to_le_bytes());
            out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
            out.extend_from_slice(data);
            for b in data {
                checksum ^= b;
            }
        }
        while (out.len() + 1) % 16 != 0 {
            out.push(0);
        }
        out.push(if self.corrupt_checksum { checksum ^ 0xFF } else { checksum });
        if self.hash_flag != 0 {
            let mut digest: [u8; 32] = Sha256::digest(&out).into();
            if self.corrupt_hash {
                digest[0] ^= 0x01;
            }
            out.extend_from_slice(&digest);
        }
        out.extend_from_slice(&self.trailing);
        out
    }
}

/// A 256-byte application descriptor with the given secure version and texts.
pub fn app_desc(secure_version: u32, version: &[u8], project: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; 256];
    d[0..4].copy_from_slice(&0xABCD_5432u32.to_le_bytes());
    d[4..8].copy_from_slice(&secure_version.to_le_bytes());
    d[16..16 + version.len()].copy_from_slice(version);
    d[48..48 + project.len()].copy_from_slice(project);
    d[80..88].copy_from_slice(b"00:00:00");
    d[96..107].copy_from_slice(b"Jan  1 2026");
    d[112..116].copy_from_slice(b"v5.3");
    d
}

/// Typical ESP32-S3 layout: descriptor in DROM, code in IRAM, data in DRAM.
/// The DROM segment's data starts at image offset 32 and its load address is chosen so
/// that both agree modulo 64 KiB (0x3C00_0020 % 0x1_0000 == 32).
pub fn typical_s3() -> ImageBuilder {
    ImageBuilder::new()
        .segment(0x3C00_0020, app_desc(3, b"1.0.0", b"synthetic"))
        .segment(0x4037_0000, vec![0x11; 64])
        .segment(0x3FC8_8000, vec![0x22; 32])
}
