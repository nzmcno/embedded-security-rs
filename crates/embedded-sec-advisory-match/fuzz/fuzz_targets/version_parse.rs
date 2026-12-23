#![no_main]

use core::cmp::Ordering;

use embedded_sec_advisory_match::{evaluate_semver_events, Event, RangeVerdict, Version};
use libfuzzer_sys::fuzz_target;

// Input: two version strings separated by a newline (the second may be missing).
fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let (left, right) = text.split_once('\n').unwrap_or((text, ""));
    let (left, right) = (Version::parse(left), Version::parse(right));

    if let Ok(a) = left {
        assert_eq!(a.cmp(&a), Ordering::Equal);
        // The accepted text parses to an equal version again.
        assert_eq!(Version::parse(a.as_str()), Ok(a));
    }
    if let (Ok(a), Ok(b)) = (left, right) {
        assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
        assert_eq!(a == b, a.cmp(&b) == Ordering::Equal);
        // `introduced 0, fixed b` affects exactly the versions below `b`.
        let events = [Event::Introduced("0"), Event::Fixed(b.as_str())];
        let affected = matches!(
            evaluate_semver_events(&events, &a),
            Ok(RangeVerdict::Affected(_))
        );
        assert_eq!(affected, a < b);
    }
});
