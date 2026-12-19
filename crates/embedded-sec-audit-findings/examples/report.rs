//! Builds a small finding set from synthetic data and prints it as JSON with
//! the privacy-preserving default redaction policy.
//!
//! Experimental: authored, never run.

use embedded_sec_audit_findings::{
    json, Category, Confidence, EvidenceRef, Finding, FindingCode, FindingSet, RedactionPolicy,
    Sensitivity, Severity, Subject, SubjectKind,
};

const OPEN_NETWORK: FindingCode = match FindingCode::new("WIFI-SEC-001") {
    Ok(c) => c,
    Err(_) => panic!("invalid finding code literal"),
};
const LEGACY_CIPHER: FindingCode = match FindingCode::new("WIFI-SEC-004") {
    Ok(c) => c,
    Err(_) => panic!("invalid finding code literal"),
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut set: FindingSet<16> = FindingSet::new();

    let ap = Subject::new(SubjectKind::Bssid, "02:00:00:00:00:01", Sensitivity::Personal)?;
    set.insert(
        Finding::new(OPEN_NETWORK, Severity::High, "Network advertises no encryption")
            .with_category(Category::Configuration)
            .with_confidence(Confidence::High)
            .with_subject(ap.clone())
            .with_evidence(EvidenceRef::record(1, 17))?,
    )?;
    set.insert(
        Finding::new(LEGACY_CIPHER, Severity::Medium, "Legacy pairwise cipher advertised")
            .with_category(Category::Cryptography)
            .with_subject(ap)
            .with_evidence(EvidenceRef::byte_range(1, 4096, 22)?)?,
    )?;
    set.sort();

    let mut out = String::new();
    json::write_finding_set(&mut out, &set, &RedactionPolicy::PRIVACY_DEFAULT)?;
    println!("{out}");
    Ok(())
}
