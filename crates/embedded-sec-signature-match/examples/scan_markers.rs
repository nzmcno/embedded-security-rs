//! Scans a synthetic artifact in small chunks for benign markers.
//! Host example (std used for printing only). Authored, not executed.

use embedded_sec_signature_match::{
    Condition, Error, FeedStatus, Pattern, PatternBuf, PatternByte, Rule, Scanner,
};

/// Synthetic vendor magic, required at offset 0.
const VENDOR_MAGIC: PatternBuf<4> = match PatternBuf::parse("E9 ?? 0? 02") {
    Ok(p) => p,
    Err(_) => panic!("invalid pattern"),
};

/// ASCII "Copyright" as static data.
static COPYRIGHT: [PatternByte; 9] = [
    PatternByte::exact(b'C'),
    PatternByte::exact(b'o'),
    PatternByte::exact(b'p'),
    PatternByte::exact(b'y'),
    PatternByte::exact(b'r'),
    PatternByte::exact(b'i'),
    PatternByte::exact(b'g'),
    PatternByte::exact(b'h'),
    PatternByte::exact(b't'),
];

fn main() -> Result<(), Error> {
    let magic = VENDOR_MAGIC;
    let patterns = [
        Pattern::new(magic.as_slice()).at(0),
        Pattern::new(&COPYRIGHT).within(0, 4096),
    ];
    let rules = [
        Rule::new(1, &patterns, Condition::All),
        Rule::new(2, &patterns, Condition::Any),
    ];

    // Synthetic artifact: header, filler, a copyright notice.
    let mut artifact = vec![0xE9, 0x03, 0x02, 0x02];
    artifact.extend(core::iter::repeat(0u8).take(100));
    artifact.extend_from_slice(b"Copyright (c) synthetic example");

    let mut scanner = Scanner::<4, 8>::new(&rules, 64 * 1024)?;
    for chunk in artifact.chunks(16) {
        if scanner.feed(chunk)? == FeedStatus::BudgetExhausted {
            break;
        }
    }
    let summary = scanner.finish();
    println!(
        "scanned {} bytes, {} rule(s) matched",
        summary.bytes_scanned, summary.rules_matched
    );
    for r in scanner.results() {
        println!("rule {}: {:?} ({} pattern(s))", r.rule_id, r.verdict, r.patterns_matched);
    }
    Ok(())
}
