//! Known-answer tests. Expected values are the FIPS 180-2 / NIST CSRC published example
//! digests ("Cryptographic Standards and Guidelines: Examples with Intermediate Values",
//! https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values).

use embedded_sec_artifact_digest::{sha256, ArtifactHasher, Digest256, HasherLimits};

const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const MSG_TWO_BLOCK: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const SHA256_TWO_BLOCK: &str = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";

fn hex(d: &Digest256) -> String {
    let mut buf = [0u8; 64];
    d.encode_hex(&mut buf).unwrap().to_owned()
}

#[test]
fn sha256_one_shot() {
    assert_eq!(hex(&sha256(b"")), SHA256_EMPTY);
    assert_eq!(hex(&sha256(b"abc")), SHA256_ABC);
    assert_eq!(hex(&sha256(MSG_TWO_BLOCK)), SHA256_TWO_BLOCK);
    assert_eq!(sha256(b"abc"), Digest256::parse_hex(SHA256_ABC).unwrap());
}

#[test]
fn sha256_streaming_matches() {
    let mut h = ArtifactHasher::new(HasherLimits::UNLIMITED);
    let chunks: [&[u8]; 4] = [b"a", b"b", b"", b"c"];
    for c in chunks {
        h.update(c).unwrap();
    }
    let d = h.finalize();
    assert_eq!(d.len, 3);
    assert_eq!(d.chunks, 4);
    assert_eq!(d.sha256.to_string(), SHA256_ABC);
}

#[test]
fn empty_hasher_is_empty_string_digest() {
    let d = ArtifactHasher::default().finalize();
    assert_eq!((d.len, d.chunks), (0, 0));
    assert_eq!(d.sha256.to_string(), SHA256_EMPTY);
}

#[test]
fn two_block_message_split_across_block_boundary() {
    let mut h = ArtifactHasher::default();
    let (a, b) = MSG_TWO_BLOCK.split_at(55);
    h.update(a).unwrap();
    h.update(b).unwrap();
    assert_eq!(h.finalize().sha256.to_string(), SHA256_TWO_BLOCK);
}

#[cfg(feature = "sha512")]
#[test]
fn sha512_abc() {
    const SHA512_ABC: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                              2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
    let mut h = ArtifactHasher::default().with_sha512();
    h.update(b"abc").unwrap();
    let d = h.finalize();
    assert_eq!(d.sha512.unwrap().to_string(), SHA512_ABC);
    assert_eq!(d.sha256.to_string(), SHA256_ABC);
}

#[cfg(feature = "legacy-sha1")]
#[test]
fn legacy_sha1_abc() {
    const SHA1_ABC: &str = "a9993e364706816aba3e25717850c26c9cd0d89d";
    let mut h = ArtifactHasher::default().with_legacy_sha1();
    h.update(b"ab").unwrap();
    h.update(b"c").unwrap();
    assert_eq!(h.finalize().sha1_legacy.unwrap().to_string(), SHA1_ABC);
}

#[cfg(feature = "std")]
#[test]
fn io_write_adapter() {
    use std::io::Write;
    let mut h = ArtifactHasher::new(HasherLimits::new(3, 10));
    h.write_all(b"abc").unwrap();
    assert!(h.write_all(b"d").is_err());
    assert_eq!(h.finalize().sha256.to_string(), SHA256_ABC);
}

#[cfg(feature = "alloc")]
#[test]
fn owned_hex_string() {
    assert_eq!(sha256(b"abc").to_hex_string(), SHA256_ABC);
}
