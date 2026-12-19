//! Integration tests through the public API only.

use embedded_sec_evidence_manifest::{
    is_valid_artifact_id, parse_sha256sum, ArtifactKind, Entry, Error, Manifest, ParseErrorKind,
    Rfc3339, Sensitivity, SliceWriter, MAX_ARTIFACT_ID_LEN,
};
use proptest::prelude::*;

fn synthetic_digest(seed: u8) -> [u8; 32] {
    let mut d = [0u8; 32];
    for (i, b) in d.iter_mut().enumerate() {
        *b = seed.wrapping_mul(31).wrapping_add(i as u8);
    }
    d
}

#[test]
fn build_serialize_parse_verify() {
    let mut m = Manifest::<8>::new("CASE-2026-001", "embedded-sec-demo/0.1", 1_798_761_600)
        .unwrap();
    m.push(
        Entry::new("fw/app.bin", ArtifactKind::FirmwareImage, 1_048_576, synthetic_digest(1))
            .unwrap()
            .with_acquired_at(1_798_675_200)
            .unwrap()
            .with_source("synthetic bench image")
            .unwrap(),
    )
    .unwrap();
    m.push(
        Entry::new("dumps/flash.bin", ArtifactKind::FlashDump, 4_194_304, synthetic_digest(2))
            .unwrap()
            .with_sensitivity(Sensitivity::Restricted),
    )
    .unwrap();

    // sha256sum round trip.
    let mut buf = [0u8; 1024];
    let mut w = SliceWriter::new(&mut buf);
    m.write_sha256sum(&mut w).unwrap();
    let text = w.as_bytes();
    let mut count = 0;
    for line in parse_sha256sum(text) {
        let line = line.unwrap();
        let entry = m.find(line.name()).unwrap();
        assert!(line.verify(entry.sha256()));
        assert!(m.verify(line.name(), entry.size(), line.sha256()).unwrap().is_match());
        count += 1;
    }
    assert_eq!(count, 2);

    // Tampered digest is detected.
    let mut tampered = synthetic_digest(2);
    tampered[0] ^= 0x80;
    let v = m.verify("dumps/flash.bin", 4_194_304, &tampered).unwrap();
    assert!(v.size_matches && !v.digest_matches);

    // JSON is deterministic and contains the RFC 3339 times.
    let mut a = [0u8; 2048];
    let mut b = [0u8; 2048];
    let na = m.to_canonical_json(&mut a).unwrap();
    let nb = m.clone().to_canonical_json(&mut b).unwrap();
    assert_eq!(a[..na], b[..nb]);
    let json = core::str::from_utf8(&a[..na]).unwrap();
    assert!(json.contains("\"created_at\":\"2027-01-01T00:00:00Z\""));
    assert!(json.contains("\"acquired_at\":\"2026-12-31T00:00:00Z\""));
    assert!(json.contains("\"sensitivity\":\"restricted\""));
}

#[test]
fn rfc3339_display() {
    assert_eq!(
        Rfc3339::new(951_782_400).unwrap().to_string(),
        "2000-02-29T00:00:00Z"
    );
}

#[test]
fn tampered_sumfile_lines_rejected() {
    let input = b"00  ../../etc/passwd\n";
    let first = parse_sha256sum(input).next().unwrap();
    assert_eq!(first.unwrap_err().kind, ParseErrorKind::InvalidHex);
}

#[test]
fn errors_are_typed() {
    assert_eq!(
        Manifest::<1>::new("case id with spaces", "t", 0).err(),
        Some(Error::InvalidCaseId)
    );
}

fn artifact_id() -> impl Strategy<Value = String> {
    // Components of [a-z0-9_-] (no leading '-'), 1..4 components.
    let component = prop::collection::vec(
        prop_oneof![Just('a'), Just('z'), Just('0'), Just('9'), Just('_'), Just('.')],
        1..12,
    )
    .prop_map(|cs| {
        let mut s: String = cs.into_iter().collect();
        if s == "." || s == ".." {
            s.push('x');
        }
        s
    });
    prop::collection::vec(component, 1..4).prop_map(|parts| parts.join("/"))
}

proptest! {
    #[test]
    fn sha256sum_round_trip(
        ids in prop::collection::btree_set(artifact_id(), 0..6),
        seeds in prop::collection::vec(any::<u8>(), 6),
    ) {
        let ids: Vec<String> = ids.into_iter().collect();
        let mut m = Manifest::<6>::new("C", "T", 0).unwrap();
        for (id, seed) in ids.iter().zip(&seeds) {
            prop_assert!(is_valid_artifact_id(id));
            m.push(Entry::new(id, ArtifactKind::Other, 1, synthetic_digest(*seed)).unwrap()).unwrap();
        }
        let mut text = String::new();
        m.write_sha256sum(&mut text).unwrap();
        let parsed: Vec<_> = parse_sha256sum(text.as_bytes()).collect::<Result<Vec<_>, _>>().unwrap();
        prop_assert_eq!(parsed.len(), m.len());
        for (p, e) in parsed.iter().zip(m.entries()) {
            prop_assert_eq!(p.name(), e.id());
            prop_assert_eq!(p.sha256(), e.sha256());
        }
    }

    #[test]
    fn parser_never_panics(input in prop::collection::vec(any::<u8>(), 0..600)) {
        let mut n = 0usize;
        for item in parse_sha256sum(&input) {
            n += 1;
            if let Ok(line) = item {
                prop_assert!(is_valid_artifact_id(line.name()));
                prop_assert!(line.name().len() <= MAX_ARTIFACT_ID_LEN);
            }
        }
        prop_assert!(n <= input.len());
    }

    #[test]
    fn json_writer_handles_any_printable_source(src in "[ -~]{1,128}") {
        let mut m = Manifest::<1>::new("C", "T", 0).unwrap();
        m.push(Entry::new("a", ArtifactKind::Log, 0, [0; 32]).unwrap().with_source(&src).unwrap()).unwrap();
        let mut out = String::new();
        m.write_canonical_json(&mut out).unwrap();
        // No raw control characters; the document is closed properly.
        prop_assert!(out.bytes().all(|b| b >= 0x20));
        prop_assert!(out.ends_with("\"version\":1}"));
    }
}
