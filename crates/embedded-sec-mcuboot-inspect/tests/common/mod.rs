//! Synthetic MCUboot images. Hashes, signatures and keys are constant bytes, not real ones.
#![allow(dead_code)]

use embedded_sec_mcuboot_inspect::{inspect, Context, InputKind, Report};

pub const KEYHASH: u16 = 0x01;
pub const SHA256: u16 = 0x10;
pub const RSA2048: u16 = 0x20;
pub const ECDSA224: u16 = 0x21;
pub const ECDSA: u16 = 0x22;
pub const ED25519: u16 = 0x24;
pub const PURE: u16 = 0x25;
pub const ENC_KW: u16 = 0x31;
pub const DEPENDENCY: u16 = 0x40;
pub const COUNTER: u16 = 0x50;
pub const DECOMP_SIZE: u16 = 0x70;
pub const DECOMP_SHA: u16 = 0x71;

pub const AES128: u32 = 0x4;
pub const AES256: u32 = 0x8;
pub const LZMA2: u32 = 0x400;

/// Stands for record contents. Must never show up in any output.
pub const MARKER: &[u8] = b"SECRET-CONTENTS!";

/// `len` bytes of marker pattern.
pub fn marker(len: usize) -> Vec<u8> {
    MARKER.iter().copied().cycle().take(len).collect()
}

/// One TLV record.
pub fn record(kind: u16, contents: &[u8]) -> Vec<u8> {
    let mut out = kind.to_le_bytes().to_vec();
    out.extend(u16::try_from(contents.len()).unwrap().to_le_bytes());
    out.extend_from_slice(contents);
    out
}

pub fn counter(value: u32) -> Vec<u8> {
    record(COUNTER, &value.to_le_bytes())
}

pub fn hash() -> Vec<u8> {
    record(SHA256, &marker(32))
}

pub fn key_hash() -> Vec<u8> {
    record(KEYHASH, &marker(32))
}

pub fn ecdsa() -> Vec<u8> {
    record(ECDSA, &marker(70))
}

/// Parts of an image. `build` fills in the sizes.
#[derive(Clone)]
pub struct Image {
    pub flags: u32,
    /// Major, minor, revision (little-endian), build (little-endian).
    pub version: [u8; 8],
    pub body: Vec<u8>,
    pub protected: Vec<Vec<u8>>,
    pub unprotected: Vec<Vec<u8>>,
}

impl Image {
    /// Signed image without findings. Offsets: body 32, protected area 96, unprotected area 108,
    /// end 258.
    ///
    /// 32 + 64 = 96. Protected: 4 + (4 + 4) = 12. Unprotected: 4 + 36 + 36 + 74 = 150.
    pub fn signed() -> Self {
        Self {
            flags: 0,
            version: [1, 2, 3, 0, 4, 0, 0, 0],
            body: marker(64),
            protected: vec![counter(5)],
            unprotected: vec![hash(), key_hash(), ecdsa()],
        }
    }

    pub fn build(&self) -> Vec<u8> {
        let protected = area(0x6908, &self.protected);
        let protected = if self.protected.is_empty() {
            Vec::new()
        } else {
            protected
        };
        let mut out = Vec::new();
        out.extend(0x96F3_B83Du32.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(32u16.to_le_bytes());
        out.extend(u16::try_from(protected.len()).unwrap().to_le_bytes());
        out.extend(u32::try_from(self.body.len()).unwrap().to_le_bytes());
        out.extend(self.flags.to_le_bytes());
        out.extend(self.version);
        out.extend(0u32.to_le_bytes());
        out.extend_from_slice(&self.body);
        out.extend(protected);
        out.extend(area(0x6907, &self.unprotected));
        out
    }
}

fn area(magic: u16, records: &[Vec<u8>]) -> Vec<u8> {
    let contents = records.concat();
    let mut out = magic.to_le_bytes().to_vec();
    out.extend(u16::try_from(contents.len() + 4).unwrap().to_le_bytes());
    out.extend(contents);
    out
}

/// End of the image from `Image::signed`.
pub const SIGNED_END: usize = 258;

pub const SLOT_SIZE: usize = 0x1000;
// Trailer offsets for an alignment of 8 in a slot of 0x1000 bytes, see `src/trailer.rs`.
pub const IMAGE_OK: usize = 0xFE8;
pub const COPY_DONE: usize = 0xFE0;
pub const SWAP_INFO: usize = 0xFD8;
pub const SWAP_SIZE: usize = 0xFD0;

pub const MAGIC_A8: [u8; 16] = [
    0x77, 0xC2, 0x95, 0xF3, 0x60, 0xD2, 0xEF, 0x7F, 0x35, 0x52, 0x50, 0x0F, 0x2C, 0xB6, 0x79, 0x80,
];
pub const MAGIC_A32: [u8; 16] = [
    0x20, 0x00, 0x2D, 0xE1, 0x5D, 0x29, 0x41, 0x0B, 0x8D, 0x77, 0x67, 0x9C, 0x11, 0x0F, 0x1F, 0x8A,
];

/// `image` at the start of an otherwise erased slot, without trailer.
pub fn slot(image: &[u8]) -> Vec<u8> {
    let mut slot = vec![0xFF; SLOT_SIZE];
    slot[..image.len()].copy_from_slice(image);
    slot
}

/// The signed image in a slot with trailer magic, alignment 8.
pub fn slot_with_magic() -> Vec<u8> {
    let mut slot = slot(&Image::signed().build());
    slot[SLOT_SIZE - 16..].copy_from_slice(&MAGIC_A8);
    slot
}

pub fn image_context() -> Context {
    Context::new().with_input(InputKind::Image)
}

pub fn slot_context() -> Context {
    Context::new().with_input(InputKind::Slot)
}

pub fn codes(report: &Report) -> Vec<&'static str> {
    report.findings.iter().map(|finding| finding.code()).collect()
}

/// Report for an image file.
pub fn report(image: &Image) -> Report {
    inspect(&image.build(), &image_context()).unwrap()
}
