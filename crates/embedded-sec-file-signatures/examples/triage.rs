//! Identifies a few synthetic artifacts with built-in and caller rules.
//! Authored, not executed (Validation: NOT_RUN). Host example (uses std).

use embedded_sec_file_signatures::{
    validate_rules, Confidence, Format, Identification, Identifier, Pattern, Rule,
};

/// A hypothetical vendor container: "SYNFW" + version byte with high nibble 1.
const VENDOR_PATTERNS: &[Pattern<'static>] = &[
    Pattern::new(0, b"SYNFW"),
    Pattern::masked(5, b"\x10", b"\xF0"),
];
const VENDOR_RULES: &[Rule<'static>] =
    &[Rule::new(Format::Custom(1), Confidence::High, VENDOR_PATTERNS)];

fn main() {
    if let Err(e) = validate_rules(VENDOR_RULES, 256) {
        println!("rule table problem: {e}");
        return;
    }
    let id = Identifier::new().with_rules(VENDOR_RULES).with_max_inspect(256);

    let mut uf2 = [0u8; 512];
    uf2[0..4].copy_from_slice(&0x0A32_4655u32.to_le_bytes());
    uf2[4..8].copy_from_slice(&0x9E5D_5157u32.to_le_bytes());
    uf2[508..512].copy_from_slice(&0x0AB1_6F30u32.to_le_bytes());

    let samples: [(&str, &[u8]); 4] = [
        ("vendor", b"SYNFW\x12payload"),
        ("gzip", b"\x1F\x8B\x08\x00\x00\x00\x00\x00"),
        ("uf2 (limit 256: end magic not visible)", &uf2),
        ("text", b"just some text"),
    ];
    for (name, bytes) in samples {
        match id.identify(bytes) {
            Identification::Identified(m) => {
                println!("{name}: {} ({} confidence, {:?} rule #{})", m.format, m.confidence, m.source, m.index);
            }
            Identification::Unknown => println!("{name}: unknown"),
        }
    }
}
