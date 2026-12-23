#![no_main]

//! Audits the input as `exports` and `nfs.conf`, split at the first NUL byte, with and
//! without a version.

use embedded_sec_nfs_exports_audit::{
    audit_files, FindingKind, Findings, Setup, SourceFile, Version,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let mut parts = input.splitn(2, |byte| *byte == 0);
    let exports = parts.next().unwrap_or_default();
    let conf = parts.next().unwrap_or_default();
    let files = [
        SourceFile::exports("/etc/exports", exports),
        SourceFile::nfs_conf("/etc/nfs.conf", conf),
    ];
    let known = Setup::new()
        .with_version(Version::new(3, 2, 1))
        .with_file_system_roots(&["/srv"]);
    for setup in [Setup::new(), known] {
        let all: Findings<256> = audit_files(&files, &setup);
        if all.dropped() == 0 {
            if conf.contains(&0) {
                assert!(all.contains(FindingKind::Encoding));
            }
            if exports.is_empty() {
                assert!(all.contains(FindingKind::NoShares));
            }
        }
        for finding in all.iter() {
            assert!(finding.to_string().contains(finding.kind.code()));
            for place in [finding.place, finding.related].into_iter().flatten() {
                let text = if place.file == 0 { exports } else { conf };
                let lines = text.split(|byte| *byte == b'\n').count();
                if let Some(line) = place.line {
                    assert!((1..=lines).contains(&(line as usize)));
                }
            }
        }
        let few: Findings<1> = audit_files(&files, &setup);
        assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
        assert_eq!(few.highest_severity(), all.highest_severity());
    }
});
