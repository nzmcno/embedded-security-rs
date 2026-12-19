//! Manifest self-digest: SHA-256 of the canonical JSON (feature `sha2`).
//!
//! Uses RustCrypto `sha2` 0.10 (`Digest::new`, `Digest::update`,
//! `Digest::finalize`, verified against the sha2-0.10.9 / digest-0.10.7
//! sources). The JSON is streamed into the hasher, so no output buffer is
//! needed.

use core::fmt;

use sha2::{Digest, Sha256};

use crate::model::SHA256_LEN;
use crate::{Error, Manifest};

struct HashWriter(Sha256);

impl fmt::Write for HashWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        Digest::update(&mut self.0, s.as_bytes());
        Ok(())
    }
}

impl<const N: usize> Manifest<'_, N> {
    /// SHA-256 of [`write_canonical_json`](Self::write_canonical_json)'s
    /// output. Identical manifests always yield identical digests.
    ///
    /// # Errors
    ///
    /// None in practice (the hashing sink never fails); the `Result` mirrors
    /// [`write_canonical_json`](Self::write_canonical_json).
    pub fn self_digest(&self) -> Result<[u8; SHA256_LEN], Error> {
        let mut w = HashWriter(<Sha256 as Digest>::new());
        self.write_canonical_json(&mut w)?;
        let out = Digest::finalize(w.0);
        let mut digest = [0u8; SHA256_LEN];
        // `out` is a 32-byte GenericArray; lengths are equal.
        digest.copy_from_slice(out.as_slice());
        Ok(digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ArtifactKind, Entry};
    use std::string::String;

    #[test]
    fn self_digest_equals_hash_of_json() {
        let mut m = Manifest::<2>::new("CASE-1", "tool/0.1", 1_798_761_600).unwrap();
        m.push(Entry::new("a.bin", ArtifactKind::FlashDump, 4, [7; 32]).unwrap())
            .unwrap();
        let mut json = String::new();
        m.write_canonical_json(&mut json).unwrap();
        let expected = Sha256::digest(json.as_bytes());
        assert_eq!(m.self_digest().unwrap()[..], expected[..]);
        // Deterministic.
        assert_eq!(m.self_digest().unwrap(), m.self_digest().unwrap());
        // Any change changes the digest.
        let mut m2 = m.clone();
        m2.push(Entry::new("b.bin", ArtifactKind::Log, 0, [0; 32]).unwrap())
            .unwrap();
        assert_ne!(m.self_digest().unwrap(), m2.self_digest().unwrap());
    }

    #[test]
    fn empty_string_known_answer() {
        // FIPS 180-4 SHA-256 of the empty message (widely published value),
        // checking the hasher wiring rather than the manifest.
        let mut w = HashWriter(<Sha256 as Digest>::new());
        fmt::Write::write_str(&mut w, "").unwrap();
        let out = Digest::finalize(w.0);
        assert_eq!(
            crate::parse_sha256_hex(
                b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            )
            .unwrap()[..],
            out[..]
        );
    }
}
