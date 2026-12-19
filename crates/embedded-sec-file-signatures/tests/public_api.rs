//! Integration tests through the public API only. All inputs are synthetic
//! minimal headers built from the cited specifications, not real files.
//! Authored, not executed (Validation: NOT_RUN).

use embedded_sec_file_signatures::{
    identify, validate_rules, Confidence, Format, Identification, Identifier, Pattern, Rule,
    RuleSource, BUILTIN_RULES, DEFAULT_MAX_INSPECT,
};
use proptest::prelude::*;

/// Pads `prefix` with zeros to 64 bytes.
fn padded(prefix: &[u8]) -> [u8; 64] {
    let mut b = [0u8; 64];
    let n = prefix.len().min(64);
    b[..n].copy_from_slice(&prefix[..n]);
    b
}

fn expect(data: &[u8], format: Format, confidence: Confidence) {
    match identify(data) {
        Identification::Identified(m) => {
            assert_eq!(m.format, format, "data starts {:02X?}", &data[..data.len().min(8)]);
            assert_eq!(m.confidence, confidence, "format {format}");
            assert_eq!(m.source, RuleSource::Builtin);
        }
        Identification::Unknown => panic!("expected {format}, got Unknown"),
    }
}

#[test]
fn builtin_formats_from_synthetic_headers() {
    expect(&padded(b"\x89PNG\r\n\x1a\n"), Format::Png, Confidence::High);
    expect(&padded(b"GIF87a"), Format::Gif, Confidence::High);
    expect(&padded(b"GIF89a"), Format::Gif, Confidence::High);
    expect(&padded(b"\xFF\xD8\xFF\xE0"), Format::Jpeg, Confidence::Medium);
    expect(&padded(b"%PDF-1.7\n"), Format::Pdf, Confidence::Medium);
    expect(&padded(b"PK\x03\x04\x14\x00"), Format::Zip, Confidence::Medium);
    expect(&padded(b"PK\x05\x06"), Format::Zip, Confidence::Low);
    // gzip: ID1 ID2 CM=8 FLG=0x08 (FNAME), reserved bits clear.
    expect(&padded(b"\x1F\x8B\x08\x08"), Format::Gzip, Confidence::Medium);
    expect(&padded(b"7z\xBC\xAF\x27\x1C\x00\x04"), Format::SevenZip, Confidence::High);
    expect(&padded(b"\xFD7zXZ\x00\x00\x04"), Format::Xz, Confidence::High);
    expect(&padded(b"\x28\xB5\x2F\xFD"), Format::Zstd, Confidence::Medium);
    // ELF64 little-endian, EV_CURRENT.
    expect(&padded(b"\x7FELF\x02\x01\x01"), Format::Elf, Confidence::High);
    expect(&padded(b"\xFE\xED\xFA\xCE"), Format::MachO, Confidence::Medium);
    expect(&padded(b"\xCF\xFA\xED\xFE"), Format::MachO, Confidence::Medium);
    expect(&padded(b"\xD4\xC3\xB2\xA1\x02\x00\x04\x00"), Format::Pcap, Confidence::Medium);
    expect(&padded(b"\xA1\xB2\x3C\x4D"), Format::Pcap, Confidence::Medium);
    expect(
        &padded(b"\x0A\x0D\x0D\x0A\x1C\x00\x00\x00\x4D\x3C\x2B\x1A"),
        Format::PcapNg,
        Confidence::High,
    );
    expect(
        &padded(b"\x0A\x0D\x0D\x0A\x00\x00\x00\x1C\x1A\x2B\x3C\x4D"),
        Format::PcapNg,
        Confidence::High,
    );
    expect(&padded(b"SQLite format 3\x00\x10\x00"), Format::Sqlite3, Confidence::High);
    expect(&padded(b"\xD9\xD9\xF7\xA0"), Format::CborSelfDescribed, Confidence::Medium);
    expect(b":020000040800F2\n", Format::IntelHex, Confidence::Low);
}

#[test]
fn pe_and_mz() {
    let mut pe = [0u8; 0x100];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    expect(&pe, Format::Pe, Confidence::High);

    // e_lfanew beyond the data: only the weak MZ claim remains.
    pe[0x3C..0x40].copy_from_slice(&0x1000u32.to_le_bytes());
    expect(&pe, Format::MzExecutable, Confidence::Low);

    // e_lfanew inside the data but beyond a small inspection limit.
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let id = Identifier::new().with_max_inspect(0x60);
    assert_eq!(id.identify(&pe).format(), Some(Format::MzExecutable));
}

#[test]
fn uf2_block_needs_end_magic() {
    let mut block = [0u8; 512];
    block[0..4].copy_from_slice(&0x0A32_4655u32.to_le_bytes());
    block[4..8].copy_from_slice(&0x9E5D_5157u32.to_le_bytes());
    block[508..512].copy_from_slice(&0x0AB1_6F30u32.to_le_bytes());
    expect(&block, Format::Uf2, Confidence::High);
    // Truncated block: end magic missing -> Unknown (no guessing).
    assert!(identify(&block[..511]).is_unknown());
    // Inspection limit below 512 -> Unknown.
    assert!(Identifier::new().with_max_inspect(511).identify(&block).is_unknown());
}

#[test]
fn esp_app_image_is_low_confidence_and_validated() {
    let mut h = [0u8; 32];
    h[0] = 0xE9;
    h[1] = 3; // segment_count
    h[2] = 2; // spi_mode DIO
    h[3] = 0x20; // spi_speed / spi_size nibbles (not checked)
    h[23] = 1; // hash_appended
    expect(&h, Format::EspAppImage, Confidence::Low);
    h[1] = 0; // no segments: implausible
    assert!(identify(&h).is_unknown());
    // Shorter than the 24-byte header.
    h[1] = 3;
    assert!(identify(&h[..23]).is_unknown());
}

#[test]
fn near_misses_are_unknown() {
    for data in [
        &b""[..],
        b"\x89PNG\r\n\x1a",          // truncated PNG
        b"GIF88a",                   // invalid GIF version
        b"\x1F\x8B\x08\x20",         // gzip reserved flag bit set
        b"\x1F\x8B\x07\x00",         // gzip with non-deflate CM
        b"\x7FELF\x03\x01\x01",      // invalid EI_CLASS
        b"\x7FELF\x01\x01\x00",      // invalid EI_VERSION
        b"\x0A\x0D\x0D\x0A\0\0\0\0\0\0\0\0", // pcapng without byte-order magic
        b":ZZ",                      // not Intel HEX
        b"\xD9\xD9",                 // truncated CBOR tag
        b"hello world",
    ] {
        assert!(identify(data).is_unknown(), "{data:02X?}");
    }
}

const FW_PATTERNS: &[Pattern<'static>] = &[
    Pattern::new(0, b"SYNFW"),
    // Version byte at offset 5: high nibble must be 0x1.
    Pattern::masked(5, b"\x10", b"\xF0"),
];
const FW_RULES: &[Rule<'static>] = &[Rule::new(Format::Custom(0x0101), Confidence::High, FW_PATTERNS)];

#[test]
fn caller_rules_extend_and_override() {
    assert_eq!(validate_rules(FW_RULES, DEFAULT_MAX_INSPECT), Ok(()));
    let id = Identifier::new().with_rules(FW_RULES);
    assert_eq!(id.identify(b"SYNFW\x13rest").format(), Some(Format::Custom(0x0101)));
    assert!(id.identify(b"SYNFW\x23rest").is_unknown());
    // Built-ins still active.
    assert_eq!(id.identify(&padded(b"GIF89a")).format(), Some(Format::Gif));
    // Caller-only mode.
    let only = Identifier::new().with_rules(FW_RULES).without_builtin();
    assert!(only.identify(&padded(b"GIF89a")).is_unknown());
}

#[test]
fn builtin_table_is_valid_and_non_empty() {
    assert!(!BUILTIN_RULES.is_empty());
    assert_eq!(validate_rules(BUILTIN_RULES, DEFAULT_MAX_INSPECT), Ok(()));
}

proptest! {
    #[test]
    fn identify_never_panics(data in proptest::collection::vec(any::<u8>(), 0..1200)) {
        let _ = identify(&data);
        let id = Identifier::new();
        let best = id.identify(&data);
        // The best match has the highest confidence of all matches.
        if let Some(b) = best.matched() {
            for m in id.matches(&data) {
                prop_assert!(m.confidence <= b.confidence);
            }
        } else {
            prop_assert_eq!(id.matches(&data).count(), 0);
        }
    }

    #[test]
    fn bytes_beyond_the_limit_are_ignored(
        data in proptest::collection::vec(any::<u8>(), 0..300),
        limit in 0usize..300,
    ) {
        let id = Identifier::new().with_max_inspect(limit);
        let cut = &data[..data.len().min(limit)];
        prop_assert_eq!(id.identify(&data), id.identify(cut));
    }

    #[test]
    fn known_prefix_survives_random_tail(tail in proptest::collection::vec(any::<u8>(), 0..64)) {
        let mut data = b"SQLite format 3\x00".to_vec();
        data.extend_from_slice(&tail);
        prop_assert_eq!(identify(&data).format(), Some(Format::Sqlite3));
    }
}
