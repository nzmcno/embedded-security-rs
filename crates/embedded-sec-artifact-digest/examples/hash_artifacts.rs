//! Hashes two synthetic artifacts in chunks, records them in a manifest and verifies a
//! modified copy. Host example; not executed in the authoring phase.

use embedded_sec_artifact_digest::{
    ArtifactHasher, ArtifactId, Error, HasherLimits, Manifest, ManifestEntry,
};

fn hash_in_chunks(data: &[u8]) -> Result<embedded_sec_artifact_digest::ArtifactDigests, Error> {
    let mut h = ArtifactHasher::new(HasherLimits::new(1024 * 1024, 4096));
    for chunk in data.chunks(64) {
        h.update(chunk)?;
    }
    Ok(h.finalize())
}

fn main() -> Result<(), Error> {
    let firmware = vec![0xA5u8; 1000];
    let table = vec![0xFFu8; 0xC00];

    let mut manifest = Manifest::<4>::new();
    for (id, data) in [("app0.bin", &firmware), ("partition-table.bin", &table)] {
        let d = hash_in_chunks(data)?;
        println!("{id}: {} bytes in {} chunks, sha256 {}", d.len, d.chunks, d.sha256);
        manifest.push(ManifestEntry::from_digests(ArtifactId::new(id)?, &d))?;
    }

    let mut tampered = firmware.clone();
    tampered[10] ^= 1;
    let d = hash_in_chunks(&tampered)?;
    println!("verify tampered app0.bin: {:?}", manifest.verify_digests("app0.bin", &d));
    Ok(())
}
