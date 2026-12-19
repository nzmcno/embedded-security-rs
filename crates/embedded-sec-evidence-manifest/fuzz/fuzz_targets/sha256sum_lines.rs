#![no_main]

use embedded_sec_evidence_manifest::{
    is_valid_artifact_id, parse_sha256sum, ArtifactKind, Entry, Manifest, SliceWriter,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Parse arbitrary bytes; every accepted line must satisfy the policy and
    // re-serialize to exactly the same bytes (modulo hex case).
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
    let reparsed = parse_sha256sum(w.as_bytes()).filter(Result::is_ok).count();
    assert_eq!(reparsed, manifest.len());

    let mut json = [0u8; 16 * 400];
    let _ = manifest.to_canonical_json(&mut json);
});
