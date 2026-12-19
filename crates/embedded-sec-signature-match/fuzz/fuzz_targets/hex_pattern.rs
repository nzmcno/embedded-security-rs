#![no_main]

use embedded_sec_signature_match::{parse_hex_into, PatternBuf, PatternByte};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let const_result = PatternBuf::<16>::parse(text);
    let mut buf = [PatternByte::ANY; 16];
    let runtime_result = parse_hex_into(text, &mut buf);
    // Both parsers share the tokenizer and must agree.
    match (const_result, runtime_result) {
        (Ok(p), Ok(n)) => {
            assert_eq!(p.as_slice(), &buf[..n]);
            assert_eq!(text.len(), 3 * n - 1);
        }
        (Err(a), Err(b)) => assert_eq!(a, b),
        _ => panic!("parsers disagree"),
    }
});
