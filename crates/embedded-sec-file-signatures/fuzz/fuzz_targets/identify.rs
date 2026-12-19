//! Fuzz target: identification must never panic, must respect the
//! inspection limit and must report a best match consistent with all matches.
//! Authored, not executed (Validation: NOT_RUN).
#![no_main]

use embedded_sec_file_signatures::{Identifier, DEFAULT_MAX_INSPECT};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // First byte (if any) selects an inspection limit; the rest is the input.
    let (limit, input) = match data.split_first() {
        Some((&b, rest)) => (usize::from(b) * 8, rest),
        None => (DEFAULT_MAX_INSPECT, data),
    };
    let id = Identifier::new().with_max_inspect(limit);
    let best = id.identify(input);

    // Bounded inspection: bytes past the limit cannot change the result.
    let cut = input.get(..limit).unwrap_or(input);
    assert_eq!(best, id.identify(cut));

    // The best match has maximal confidence among all matches.
    match best.matched() {
        Some(b) => {
            for m in id.matches(input) {
                assert!(m.confidence <= b.confidence);
            }
        }
        None => assert_eq!(id.matches(input).count(), 0),
    }
});
