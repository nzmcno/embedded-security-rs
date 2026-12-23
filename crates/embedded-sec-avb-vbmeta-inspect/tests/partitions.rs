//! Questions about one partition, and the table of published test keys.

mod common;

use common::*;
use embedded_sec_avb_vbmeta_inspect::{
    compare_digest, coverage, parse_vbmeta, published_test_key, Coverage, DigestComparison,
    TestKey, MAX_DESCRIPTORS,
};

fn covers(spec: &Spec, partition: &str) -> Coverage {
    coverage(&parse_vbmeta(&spec.build()).unwrap(), partition)
}

fn compare(spec: &Spec, partition: &str, digest: &[u8]) -> DigestComparison {
    compare_digest(&parse_vbmeta(&spec.build()).unwrap(), partition, digest)
}

/// Clean structure with a hash descriptor whose contents do not fit in front.
fn with_malformed_hash() -> Spec {
    let mut hash = Hash::named("dtbo").build();
    put32(&mut hash, 64, 33);
    let mut spec = Spec::clean();
    spec.descriptors.insert(0, hash);
    spec
}

#[test]
fn coverage_names_the_kind() {
    let mut spec = Spec::clean();
    spec.descriptors.push(chain("vendor", 1, 0, &rsa_key()));
    assert_eq!(covers(&spec, "boot"), Coverage::Hash);
    assert_eq!(covers(&spec, "system"), Coverage::Hashtree);
    assert_eq!(covers(&spec, "vendor"), Coverage::Chain);
    for name in ["", "boo", "boot_a", "BOOT"] {
        assert_eq!(covers(&spec, name), Coverage::Missing);
    }
    spec.descriptors.push(Hash::named("vendor").build());
    assert_eq!(covers(&spec, "vendor"), Coverage::Several);
}

#[test]
fn coverage_is_unknown_if_something_is_hidden() {
    let spec = with_malformed_hash();
    assert_eq!(covers(&spec, "dtbo"), Coverage::Unknown);
    assert_eq!(covers(&spec, "boot"), Coverage::Hash);

    let mut spec = Spec::clean();
    spec.descriptors.push(vec![0; 8]);
    assert_eq!(covers(&spec, "dtbo"), Coverage::Unknown);

    // A malformed property names no partition.
    let mut spec = Spec::clean();
    let mut property = property(b"key", b"value");
    put64(&mut property, 24, 1000);
    spec.descriptors.push(property);
    assert_eq!(covers(&spec, "dtbo"), Coverage::Missing);

    let mut spec = Spec::clean();
    spec.descriptors.resize(MAX_DESCRIPTORS, cmdline(0, b""));
    assert_eq!(covers(&spec, "dtbo"), Coverage::Missing);
    spec.descriptors.push(Hash::named("dtbo").build());
    assert_eq!(covers(&spec, "dtbo"), Coverage::Unknown);
}

#[test]
fn a_digest_is_compared() {
    let spec = Spec::clean();
    assert_eq!(compare(&spec, "boot", &[0x52; 32]), DigestComparison::Match);
    assert_eq!(compare(&spec, "boot", &[0x53; 32]), DigestComparison::Mismatch);
    assert_eq!(compare(&spec, "boot", &[0x52; 64]), DigestComparison::LengthDiffers);
    assert_eq!(compare(&spec, "boot", &[]), DigestComparison::LengthDiffers);
    // The root digest of a hashtree is something else.
    assert_eq!(compare(&spec, "system", &[0x62; 32]), DigestComparison::NoDescriptor);
    assert_eq!(compare(&spec, "vendor", &[0x52; 32]), DigestComparison::NoDescriptor);
}

#[test]
fn all_hash_descriptors_of_a_partition_must_match() {
    let mut spec = Spec::clean();
    spec.descriptors.push(Hash::boot().build());
    assert_eq!(compare(&spec, "boot", &[0x52; 32]), DigestComparison::Match);
    spec.descriptors.push(Hash { digest: vec![0x53; 32], ..Hash::boot() }.build());
    assert_eq!(compare(&spec, "boot", &[0x52; 32]), DigestComparison::Mismatch);
}

#[test]
fn a_persistent_digest_never_matches() {
    let mut spec = Spec::clean();
    spec.descriptors[0] = Hash { digest: Vec::new(), ..Hash::boot() }.build();
    assert_eq!(compare(&spec, "boot", &[]), DigestComparison::NotStored);
    assert_eq!(compare(&spec, "boot", &[0x52; 32]), DigestComparison::NotStored);
    // Also not next to a descriptor that matches.
    spec.descriptors.push(Hash::boot().build());
    assert_eq!(compare(&spec, "boot", &[0x52; 32]), DigestComparison::NotStored);
}

#[test]
fn a_match_is_uncertain_if_a_descriptor_is_hidden() {
    let spec = with_malformed_hash();
    assert_eq!(compare(&spec, "boot", &[0x52; 32]), DigestComparison::Unknown);
    assert_eq!(compare(&spec, "boot", &[0x53; 32]), DigestComparison::Mismatch);
    assert_eq!(compare(&spec, "dtbo", &[0x52; 32]), DigestComparison::Unknown);
}

/// The digest that `avb_slot_verify_unittest.cc` of AVB expects for `testkey_rsa2048`.
#[test]
fn a_published_test_key_is_known() {
    let hex = "22de3994532196f61c039e90260d78a93a4c57362c7e789be928036e80b77c8c";
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).unwrap();
    }
    assert_eq!(published_test_key(&digest), Some(TestKey::Rsa2048));
    digest[31] ^= 1;
    assert_eq!(published_test_key(&digest), None);
}
