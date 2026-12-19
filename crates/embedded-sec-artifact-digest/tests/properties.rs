//! Property tests: chunking invariance, hex round trip, hex parser robustness.

use embedded_sec_artifact_digest::{sha256, ArtifactHasher, Digest256, LegacySha1Digest};
use proptest::prelude::*;

proptest! {
    #[test]
    fn any_chunking_equals_one_shot(
        data in proptest::collection::vec(any::<u8>(), 0..1024),
        cuts in proptest::collection::vec(any::<usize>(), 0..16),
    ) {
        let mut points: Vec<usize> = cuts.iter().map(|c| c % (data.len() + 1)).collect();
        points.sort_unstable();
        let mut h = ArtifactHasher::default();
        let mut start = 0;
        for p in points {
            h.update(&data[start..p]).unwrap();
            start = p;
        }
        h.update(&data[start..]).unwrap();
        let d = h.finalize();
        prop_assert_eq!(d.len, data.len() as u64);
        prop_assert_eq!(d.sha256, sha256(&data));
    }

    #[test]
    fn hex_round_trip(bytes in any::<[u8; 32]>()) {
        let d = Digest256::from_bytes(bytes);
        let mut buf = [0u8; 64];
        let s = d.encode_hex(&mut buf).unwrap();
        prop_assert!(s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
        prop_assert_eq!(Digest256::parse_hex(s).unwrap(), d);
        prop_assert_eq!(d.to_string(), s);
    }

    #[test]
    fn parse_hex_never_panics(s in ".{0,80}") {
        let _ = Digest256::parse_hex(&s);
        let _ = LegacySha1Digest::parse_hex(&s);
    }
}
