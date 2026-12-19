#![no_main]

use embedded_sec_dependency_manifest::{
    LicenseExpression, LicensePolicy, LicenseVerdict, Node, SpdxLimits,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let allow: &[&[u8]] = &[b"MIT", b"Apache-2.0"];
    let deny: &[&[u8]] = &[b"GPL-3.0-only"];
    let policy = LicensePolicy::new(allow, deny).with_or_later(true);
    for (slash, lowercase) in [(false, false), (true, false), (false, true), (true, true)] {
        let limits = SpdxLimits::DEFAULT
            .with_slash_as_or(slash)
            .with_lowercase_operators(lowercase);
        if let Ok(expr) = LicenseExpression::<'_, 64>::parse(data, &limits) {
            // Postfix well-formedness: stack depth never below 1, ends at 1.
            let mut depth = 0usize;
            for node in expr.nodes() {
                match node {
                    Node::Leaf(_) => depth += 1,
                    _ => {
                        assert!(depth >= 2);
                        depth -= 1;
                    }
                }
            }
            assert_eq!(depth, 1);
            let v = expr.evaluate(&policy);
            assert!(matches!(
                v,
                LicenseVerdict::Allowed | LicenseVerdict::NotAllowed | LicenseVerdict::Denied
            ));
        }
    }
});
