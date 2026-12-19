//! Built-in rule table. Every entry is written from the public specification
//! cited next to it (paraphrased; see `docs/design.md` for full references).
//! Not derived from libmagic or shared-mime-info data.

use crate::rule::{Confidence, Format, Pattern, Rule};

// --- Images and documents -------------------------------------------------

/// W3C PNG Specification (Third Edition) §5.2 "PNG signature".
const PNG: &[Pattern<'static>] = &[Pattern::new(0, b"\x89PNG\r\n\x1a\n")];
/// GIF89a specification §17 "Header" (signature "GIF" + version "87a"/"89a").
const GIF87A: &[Pattern<'static>] = &[Pattern::new(0, b"GIF87a")];
const GIF89A: &[Pattern<'static>] = &[Pattern::new(0, b"GIF89a")];
/// ITU-T T.81 Annex B: SOI marker X'FFD8' followed by the X'FF' prefix of the
/// next marker.
const JPEG: &[Pattern<'static>] = &[Pattern::new(0, b"\xFF\xD8\xFF")];
/// ISO 32000-1:2008 §7.5.2 "File header" ("%PDF-" followed by a version).
/// Only offset 0 is checked although readers may accept leading garbage.
const PDF: &[Pattern<'static>] = &[Pattern::new(0, b"%PDF-")];

// --- Archives and compression ---------------------------------------------

/// PKWARE APPNOTE.TXT §4.3.7: local file header signature 0x04034b50 (LE).
const ZIP: &[Pattern<'static>] = &[Pattern::new(0, b"PK\x03\x04")];
/// PKWARE APPNOTE.TXT §4.3.16: end of central directory signature 0x06054b50;
/// a file *starting* with it is an empty archive.
const ZIP_EMPTY: &[Pattern<'static>] = &[Pattern::new(0, b"PK\x05\x06")];
/// RFC 1952 §2.3.1: ID1 = 0x1F, ID2 = 0x8B, CM = 8 (deflate); FLG bits 5..7
/// are reserved and must be zero.
const GZIP: &[Pattern<'static>] = &[
    Pattern::new(0, b"\x1F\x8B\x08"),
    Pattern::masked(3, b"\x00", b"\xE0"),
];
/// 7-Zip `7zFormat.txt` "SignatureHeader": '7' 'z' 0xBC 0xAF 0x27 0x1C.
const SEVEN_ZIP: &[Pattern<'static>] = &[Pattern::new(0, b"7z\xBC\xAF\x27\x1C")];
/// The .xz File Format §2.1.1.1 "Header Magic Bytes": 0xFD '7' 'z' 'X' 'Z' 0x00.
const XZ: &[Pattern<'static>] = &[Pattern::new(0, b"\xFD7zXZ\x00")];
/// RFC 8878 §3.1.1: Magic_Number 0xFD2FB528, little-endian.
const ZSTD: &[Pattern<'static>] = &[Pattern::new(0, b"\x28\xB5\x2F\xFD")];

// --- Executables --------------------------------------------------------

/// System V ABI (gABI) "ELF Identification": e_ident[EI_MAG0..EI_MAG3] =
/// 0x7F 'E' 'L' 'F'; EI_VERSION (index 6) = EV_CURRENT (1).
const ELF: &[Pattern<'static>] = &[Pattern::new(0, b"\x7FELF"), Pattern::new(6, b"\x01")];
/// Apple Mach-O File Format Reference: MH_MAGIC 0xFEEDFACE, MH_MAGIC_64
/// 0xFEEDFACF, stored in the file's byte order (big- or little-endian).
const MACHO_32_BE: &[Pattern<'static>] = &[Pattern::new(0, b"\xFE\xED\xFA\xCE")];
const MACHO_64_BE: &[Pattern<'static>] = &[Pattern::new(0, b"\xFE\xED\xFA\xCF")];
const MACHO_32_LE: &[Pattern<'static>] = &[Pattern::new(0, b"\xCE\xFA\xED\xFE")];
const MACHO_64_LE: &[Pattern<'static>] = &[Pattern::new(0, b"\xCF\xFA\xED\xFE")];
/// Microsoft "PE Format": MS-DOS stub begins with "MZ"; the u32 at 0x3C
/// (`e_lfanew`) is the file offset of the "PE\0\0" signature.
const MZ: &[Pattern<'static>] = &[Pattern::new(0, b"MZ")];
/// Espressif ESP-IDF "App Image Format" / `esp_app_format.h`:
/// `ESP_IMAGE_HEADER_MAGIC` = 0xE9 (single byte, hence Low confidence).
const ESP_APP: &[Pattern<'static>] = &[Pattern::new(0, b"\xE9")];
/// microsoft/uf2 README: magicStart0 0x0A324655 @0, magicStart1 0x9E5D5157
/// @4, magicEnd 0x0AB16F30 @508; all little-endian u32.
const UF2: &[Pattern<'static>] = &[
    Pattern::new(0, b"\x55\x46\x32\x0A"),
    Pattern::new(4, b"\x57\x51\x5D\x9E"),
    Pattern::new(508, b"\x30\x6F\xB1\x0A"),
];
/// Intel "Hexadecimal Object File Format Specification" Rev. A: records start
/// with ':' (further checked by [`intel_hex_record_start`]).
const INTEL_HEX: &[Pattern<'static>] = &[Pattern::new(0, b":")];

// --- Captures and data ----------------------------------------------------

/// IETF draft-ietf-opsawg-pcap, File Header "Magic Number": 0xA1B2C3D4
/// (microseconds) or 0xA1B23C4D (nanoseconds), in the writer's byte order.
const PCAP_US_BE: &[Pattern<'static>] = &[Pattern::new(0, b"\xA1\xB2\xC3\xD4")];
const PCAP_US_LE: &[Pattern<'static>] = &[Pattern::new(0, b"\xD4\xC3\xB2\xA1")];
const PCAP_NS_BE: &[Pattern<'static>] = &[Pattern::new(0, b"\xA1\xB2\x3C\x4D")];
const PCAP_NS_LE: &[Pattern<'static>] = &[Pattern::new(0, b"\x4D\x3C\xB2\xA1")];
/// IETF draft-ietf-opsawg-pcapng §4.1 "Section Header Block": Block Type
/// 0x0A0D0D0A (palindromic) and Byte-Order Magic 0x1A2B3C4D at offset 8.
const PCAPNG_LE: &[Pattern<'static>] = &[
    Pattern::new(0, b"\x0A\x0D\x0D\x0A"),
    Pattern::new(8, b"\x4D\x3C\x2B\x1A"),
];
const PCAPNG_BE: &[Pattern<'static>] = &[
    Pattern::new(0, b"\x0A\x0D\x0D\x0A"),
    Pattern::new(8, b"\x1A\x2B\x3C\x4D"),
];
/// SQLite file format §1.3.1 "Magic Header String": "SQLite format 3\0".
const SQLITE3: &[Pattern<'static>] = &[Pattern::new(0, b"SQLite format 3\x00")];
/// RFC 8949 §3.4.6 "Self-Described CBOR": tag 55799 encoded as 0xD9 0xD9 0xF7.
const CBOR_SELF_DESCRIBED: &[Pattern<'static>] = &[Pattern::new(0, b"\xD9\xD9\xF7")];

// --- Validators -----------------------------------------------------------

/// ELF: EI_CLASS (index 4) is ELFCLASS32/64 (1/2) and EI_DATA (index 5) is
/// ELFDATA2LSB/MSB (1/2).
fn elf_ident(window: &[u8]) -> bool {
    matches!(window.get(4).copied(), Some(1 | 2)) && matches!(window.get(5).copied(), Some(1 | 2))
}

/// PE: bounds-checked read of `e_lfanew` (u32 LE at 0x3C) and comparison of
/// the four bytes there with "PE\0\0". Only the inspected window is read.
fn pe_signature(window: &[u8]) -> bool {
    let Some(raw) = window.get(0x3C..0x40) else {
        return false;
    };
    let Ok(bytes) = <[u8; 4]>::try_from(raw) else {
        return false;
    };
    let Ok(offset) = usize::try_from(u32::from_le_bytes(bytes)) else {
        return false;
    };
    let Some(end) = offset.checked_add(4) else {
        return false;
    };
    window.get(offset..end) == Some(b"PE\0\0".as_slice())
}

/// ESP app image header (24 bytes, packed, per `esp_app_format.h`):
/// `segment_count` (offset 1) in 1..=16 (`ESP_IMAGE_MAX_SEGMENTS`), `spi_mode`
/// (offset 2) one of the six `esp_image_spi_mode_t` values (0..=5) and
/// `hash_appended` (offset 23) 0 or 1.
fn esp_app_header(window: &[u8]) -> bool {
    let (Some(&segments), Some(&spi_mode), Some(&hash_appended)) =
        (window.get(1), window.get(2), window.get(23))
    else {
        return false;
    };
    (1..=16).contains(&segments) && spi_mode <= 5 && hash_appended <= 1
}

/// Intel HEX: after ':' come byte count (2 hex digits), address (4) and record
/// type (2), i.e. 8 hex digits; record types 00..=05 are defined.
fn intel_hex_record_start(window: &[u8]) -> bool {
    let Some(digits) = window.get(1..9) else {
        return false;
    };
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    matches!(digits.get(6..8), Some([b'0', b'0'..=b'5']))
}

/// Built-in rules, evaluated in this order (earlier wins confidence ties).
pub static BUILTIN_RULES: &[Rule<'static>] = &[
    Rule::new(Format::Png, Confidence::High, PNG),
    Rule::new(Format::Gif, Confidence::High, GIF87A),
    Rule::new(Format::Gif, Confidence::High, GIF89A),
    Rule::new(Format::Jpeg, Confidence::Medium, JPEG),
    Rule::new(Format::Pdf, Confidence::Medium, PDF),
    Rule::new(Format::Zip, Confidence::Medium, ZIP),
    Rule::new(Format::Zip, Confidence::Low, ZIP_EMPTY),
    Rule::new(Format::Gzip, Confidence::Medium, GZIP),
    Rule::new(Format::SevenZip, Confidence::High, SEVEN_ZIP),
    Rule::new(Format::Xz, Confidence::High, XZ),
    Rule::new(Format::Zstd, Confidence::Medium, ZSTD),
    Rule::new(Format::Elf, Confidence::High, ELF).with_validator(elf_ident),
    Rule::new(Format::MachO, Confidence::Medium, MACHO_32_BE),
    Rule::new(Format::MachO, Confidence::Medium, MACHO_64_BE),
    Rule::new(Format::MachO, Confidence::Medium, MACHO_32_LE),
    Rule::new(Format::MachO, Confidence::Medium, MACHO_64_LE),
    Rule::new(Format::Pe, Confidence::High, MZ).with_validator(pe_signature),
    Rule::new(Format::MzExecutable, Confidence::Low, MZ),
    Rule::new(Format::Pcap, Confidence::Medium, PCAP_US_BE),
    Rule::new(Format::Pcap, Confidence::Medium, PCAP_US_LE),
    Rule::new(Format::Pcap, Confidence::Medium, PCAP_NS_BE),
    Rule::new(Format::Pcap, Confidence::Medium, PCAP_NS_LE),
    Rule::new(Format::PcapNg, Confidence::High, PCAPNG_LE),
    Rule::new(Format::PcapNg, Confidence::High, PCAPNG_BE),
    Rule::new(Format::Sqlite3, Confidence::High, SQLITE3),
    Rule::new(Format::Uf2, Confidence::High, UF2),
    Rule::new(Format::EspAppImage, Confidence::Low, ESP_APP).with_validator(esp_app_header),
    Rule::new(Format::IntelHex, Confidence::Low, INTEL_HEX).with_validator(intel_hex_record_start),
    Rule::new(Format::CborSelfDescribed, Confidence::Medium, CBOR_SELF_DESCRIBED),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_builtin_rule_is_well_formed() {
        assert_eq!(crate::validate_rules(BUILTIN_RULES, crate::DEFAULT_MAX_INSPECT), Ok(()));
    }

    #[test]
    fn elf_validator() {
        assert!(elf_ident(b"\x7FELF\x01\x01\x01"));
        assert!(elf_ident(b"\x7FELF\x02\x02\x01"));
        assert!(!elf_ident(b"\x7FELF\x03\x01\x01"));
        assert!(!elf_ident(b"\x7FELF\x01\x00\x01"));
        assert!(!elf_ident(b"\x7FELF"));
    }

    #[test]
    fn pe_validator_bounds() {
        let mut img = [0u8; 0x48];
        img[0] = b'M';
        img[1] = b'Z';
        img[0x3C] = 0x40; // e_lfanew = 0x40
        img[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert!(pe_signature(&img));
        // Signature cut off by the window.
        assert!(!pe_signature(&img[..0x43]));
        // e_lfanew far out of range.
        img[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(!pe_signature(&img));
        // Header shorter than 0x40 bytes.
        assert!(!pe_signature(b"MZ"));
    }

    #[test]
    fn esp_validator() {
        let mut h = [0u8; 24];
        h[0] = 0xE9;
        h[1] = 4; // segments
        h[2] = 2; // DIO
        h[23] = 1;
        assert!(esp_app_header(&h));
        h[1] = 0;
        assert!(!esp_app_header(&h));
        h[1] = 17;
        assert!(!esp_app_header(&h));
        h[1] = 16;
        h[2] = 6;
        assert!(!esp_app_header(&h));
        h[2] = 5;
        h[23] = 2;
        assert!(!esp_app_header(&h));
        assert!(!esp_app_header(&h[..23]));
    }

    #[test]
    fn intel_hex_validator() {
        assert!(intel_hex_record_start(b":10010000214601360121470136007EFE09D2190140"));
        assert!(intel_hex_record_start(b":00000001FF"));
        assert!(intel_hex_record_start(b":0400000500000000F7"));
        assert!(!intel_hex_record_start(b":00000006FA"));
        assert!(!intel_hex_record_start(b":0000G001FF"));
        assert!(!intel_hex_record_start(b":000000"));
    }
}
