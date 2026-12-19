//! Manifest and limit behaviour via the public API.

use embedded_sec_artifact_digest::{
    sha256, ArtifactHasher, ArtifactId, ConstantTimeEq, Digest256, Error, HasherLimits,
    Manifest, ManifestEntry, VerifyOutcome,
};

fn entry(id: &str, data: &[u8]) -> ManifestEntry {
    let mut h = ArtifactHasher::default();
    h.update(data).unwrap();
    ManifestEntry::from_digests(ArtifactId::new(id).unwrap(), &h.finalize())
}

#[test]
fn push_get_verify() {
    let mut m = Manifest::<2>::new();
    assert!(m.is_empty());
    m.push(entry("app0.bin", b"firmware")).unwrap();
    m.push(entry("ptable.bin", b"table")).unwrap();
    assert_eq!(m.len(), 2);
    assert_eq!(m.get("app0.bin").map(|e| e.len), Some(8));
    assert_eq!(m.iter().count(), 2);

    assert_eq!(m.verify("app0.bin", 8, &sha256(b"firmware")), VerifyOutcome::Match);
    assert_eq!(m.verify("app0.bin", 8, &sha256(b"firmwarE")), VerifyOutcome::DigestMismatch);
    assert_eq!(
        m.verify("app0.bin", 9, &sha256(b"firmware!")),
        VerifyOutcome::LengthMismatch { expected: 8, observed: 9 }
    );
    assert_eq!(m.verify("missing", 0, &sha256(b"")), VerifyOutcome::UnknownArtifact);

    let mut h = ArtifactHasher::default();
    h.update(b"tab").unwrap();
    h.update(b"le").unwrap();
    assert_eq!(m.verify_digests("ptable.bin", &h.finalize()), VerifyOutcome::Match);
}

#[test]
fn capacity_and_duplicates() {
    let mut m = Manifest::<1>::new();
    m.push(entry("a", b"1")).unwrap();
    assert_eq!(m.push(entry("a", b"2")), Err(Error::DuplicateArtifact));
    assert_eq!(m.push(entry("b", b"2")), Err(Error::ManifestFull));
    let mut zero = Manifest::<0>::new();
    assert_eq!(zero.push(entry("a", b"1")), Err(Error::ManifestFull));
}

#[test]
fn limits_boundaries() {
    // Exactly at the limit succeeds; one more byte fails and is not absorbed.
    let mut h = ArtifactHasher::new(HasherLimits::new(3, u64::MAX));
    h.update(b"abc").unwrap();
    assert_eq!(h.update(b"d"), Err(Error::LengthLimitExceeded { limit: 3 }));
    assert_eq!(h.finalize().sha256, sha256(b"abc"));

    let mut h = ArtifactHasher::new(HasherLimits::new(u64::MAX, 1));
    h.update(b"").unwrap();
    assert_eq!(h.update(b""), Err(Error::ChunkLimitExceeded { limit: 1 }));

    let mut h = ArtifactHasher::new(HasherLimits::new(0, 0));
    assert_eq!(h.update(b""), Err(Error::ChunkLimitExceeded { limit: 0 }));
    assert_eq!(h.update(b"x"), Err(Error::LengthLimitExceeded { limit: 0 }));
    assert!(h.is_empty());
}

#[test]
fn constant_time_trait_is_usable() {
    let a = sha256(b"x");
    let b = Digest256::from_bytes(*a.as_bytes());
    assert!(bool::from(a.ct_eq(&b)));
    assert!(!bool::from(a.ct_eq(&sha256(b"y"))));
}
