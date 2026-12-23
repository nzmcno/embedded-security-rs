//! Synthetic fixtures shared by the integration tests.
#![allow(dead_code)]

use embedded_sec_otadata_inspect::{
    ota_select_crc, OtaData, Report, SelectEntry, ENTRY_SIZE, OTADATA_MIN_LEN, SECTOR_SIZE,
    STATE_UNDEFINED,
};

/// Fully erased entry.
pub const ERASED: [u8; ENTRY_SIZE] = [0xFF; ENTRY_SIZE];

/// Sequence 1, VALID. The CRC is derived by hand in `src/crc.rs`.
pub const SEQ1_VALID: [u8; ENTRY_SIZE] = [
    0x01, 0x00, 0x00, 0x00, // 0x00 ota_seq = 1 (little-endian)
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // 0x04 seq_label (erased)
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // 0x0E seq_label (erased)
    0x02, 0x00, 0x00, 0x00, // 0x18 ota_state = VALID
    0x9A, 0x98, 0x43, 0x47, // 0x1C crc = 0x4743989A
];

/// Sequence 2, PENDING_VERIFY.
pub const SEQ2_PENDING: [u8; ENTRY_SIZE] = [
    0x02, 0x00, 0x00, 0x00, // 0x00 ota_seq = 2
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // 0x04 seq_label (erased)
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // 0x0E seq_label (erased)
    0x01, 0x00, 0x00, 0x00, // 0x18 ota_state = PENDING_VERIFY
    0x74, 0x37, 0xF6, 0x55, // 0x1C crc = 0x55F63774
];

/// Only the first word was programmed (to 0). CRC(0) is 0xFFFFFFFF, so this is valid.
pub const SEQ0_REST_ERASED: [u8; ENTRY_SIZE] = [
    0x00, 0x00, 0x00, 0x00, // 0x00 ota_seq = 0
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // 0x04 seq_label (erased)
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // 0x0E seq_label (erased)
    0xFF, 0xFF, 0xFF, 0xFF, // 0x18 ota_state = UNDEFINED (erased)
    0xFF, 0xFF, 0xFF, 0xFF, // 0x1C crc = 0xFFFFFFFF (erased)
];

/// Entry with an erased label and a matching CRC.
pub fn raw_entry(sequence: u32, state: u32) -> [u8; ENTRY_SIZE] {
    let mut raw = ERASED;
    raw[0..4].copy_from_slice(&sequence.to_le_bytes());
    raw[24..28].copy_from_slice(&state.to_le_bytes());
    raw[28..32].copy_from_slice(&ota_select_crc(sequence).to_le_bytes());
    raw
}

/// Entry whose stored CRC has one flipped bit.
pub fn raw_bad_crc(sequence: u32, state: u32) -> [u8; ENTRY_SIZE] {
    let mut raw = raw_entry(sequence, state);
    raw[28] ^= 0x01;
    raw
}

/// Entry in state UNDEFINED with a matching CRC (rollback disabled).
pub fn raw_undefined(sequence: u32) -> [u8; ENTRY_SIZE] {
    raw_entry(sequence, STATE_UNDEFINED)
}

/// Decoded pair without sector tails.
pub fn data(first: [u8; ENTRY_SIZE], second: [u8; ENTRY_SIZE]) -> OtaData {
    OtaData::from_entries(
        SelectEntry::from_bytes(&first),
        SelectEntry::from_bytes(&second),
    )
}

/// Full 0x2000-byte partition image with erased tails.
pub fn image(first: [u8; ENTRY_SIZE], second: [u8; ENTRY_SIZE]) -> Vec<u8> {
    let mut bytes = vec![0xFF; OTADATA_MIN_LEN];
    bytes[..ENTRY_SIZE].copy_from_slice(&first);
    bytes[SECTOR_SIZE..SECTOR_SIZE + ENTRY_SIZE].copy_from_slice(&second);
    bytes
}

/// Finding codes in report order.
pub fn codes(report: &Report) -> Vec<&'static str> {
    report.findings.iter().map(|f| f.code()).collect()
}
