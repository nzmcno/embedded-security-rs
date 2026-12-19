#![no_main]

use embedded_sec_signature_match::{Condition, Pattern, PatternBuf, Rule, Scanner};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // First byte selects the chunk size; the rest is the stream.
    let Some((&sel, stream)) = data.split_first() else {
        return;
    };
    let chunk = usize::from(sel % 17) + 1;
    let (Ok(a), Ok(b)) = (
        PatternBuf::<6>::parse("00 ?1 F? ?? 7E"),
        PatternBuf::<6>::parse("FF FF"),
    ) else {
        return;
    };
    let pats = [Pattern::new(a.as_slice()), Pattern::new(b.as_slice()).within(4, 200)];
    let rules = [Rule::new(1, &pats, Condition::Any), Rule::new(2, &pats, Condition::All)];

    let mut whole = Scanner::<4, 5>::new(&rules, u64::MAX).expect("valid rules");
    whole.scan_all(stream).expect("not finished");
    let mut chunked = Scanner::<4, 5>::new(&rules, u64::MAX).expect("valid rules");
    for c in stream.chunks(chunk) {
        chunked.feed(c).expect("not finished");
    }
    chunked.finish();
    for r in 0..2 {
        for p in 0..2 {
            assert_eq!(whole.first_match(r, p), chunked.first_match(r, p));
        }
        assert_eq!(whole.verdict(r), chunked.verdict(r));
    }
});
