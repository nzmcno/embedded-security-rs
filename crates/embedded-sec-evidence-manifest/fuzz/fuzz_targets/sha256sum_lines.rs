#![no_main]

use embedded_sec_evidence_manifest::{
    is_valid_artifact_id, parse_sha256sum, ArtifactKind, Entry, Manifest, SliceWriter,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Parse arbitrary bytes. Every accepted line must satisfy the id policy,
    // and the manifest built from them must round-trip through the sha256sum
    // writer: same names and digests in the same order, and a second
    // serialization of the re-parsed manifest must be byte-identical to the
    // first (the writer's output is canonical, so hex case is normalized).
    let mut manifest = Manifest::<16>::new("FUZZ", "fuzz/0", 0).expect("valid header");
    for item in parse_sha256sum(data) {
        let Ok(line) = item else { break };
        assert!(is_valid_artifact_id(line.name()));
        let entry = Entry::new(line.name(), ArtifactKind::Other, 0, *line.sha256())
            .expect("parsed names satisfy the entry policy");
        if manifest.push(entry).is_err() {
            break;
        }
    }

    let mut out = [0u8; 16 * 200];
    let mut w = SliceWriter::new(&mut out);
    manifest.write_sha256sum(&mut w).expect("16 lines of at most 195 bytes fit");
    let first = w.as_bytes();

    let mut again = Manifest::<16>::new("FUZZ", "fuzz/0", 0).expect("valid header");
    let mut count = 0usize;
    for item in parse_sha256sum(first) {
        let line = item.expect("writer output always re-parses");
        let original = manifest.entries().get(count).expect("no extra lines");
        assert_eq!(line.name(), original.id());
        assert_eq!(line.sha256(), original.sha256());
        let entry = Entry::new(line.name(), ArtifactKind::Other, 0, *line.sha256())
            .expect("re-parsed names satisfy the entry policy");
        again.push(entry).expect("same ids, same capacity");
        count += 1;
    }
    assert_eq!(count, manifest.len());

    let mut out2 = [0u8; 16 * 200];
    let mut w2 = SliceWriter::new(&mut out2);
    again.write_sha256sum(&mut w2).expect("same content fits");
    assert_eq!(w2.as_bytes(), first, "sha256sum output must be canonical");

    let mut json = [0u8; 16 * 400];
    let _ = manifest.to_canonical_json(&mut json);
});
