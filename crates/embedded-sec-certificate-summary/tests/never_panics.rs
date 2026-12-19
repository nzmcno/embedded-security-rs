//! Property tests: the parser never panics, whatever the input.

mod common;

use embedded_sec_certificate_summary::parse_certificate;
use proptest::prelude::*;

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = parse_certificate(&bytes);
    }

    #[test]
    fn single_byte_mutations_never_panic(index in any::<usize>(), value in any::<u8>()) {
        let mut der = common::CertSpec::leaf().build();
        let i = index % der.len();
        der[i] = value;
        let _ = parse_certificate(&der);
    }

    #[test]
    fn truncation_plus_garbage_never_panics(
        cut in any::<usize>(),
        tail in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let mut der = common::CertSpec::leaf().build();
        der.truncate(cut % (der.len() + 1));
        der.extend_from_slice(&tail);
        let _ = parse_certificate(&der);
    }
}
