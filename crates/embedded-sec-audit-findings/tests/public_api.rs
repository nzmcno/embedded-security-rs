//! Integration tests over the public API only.

use embedded_sec_audit_findings::json::{self, SliceWriter};
use embedded_sec_audit_findings::{
    Category, Confidence, Error, EvidenceRef, Finding, FindingCode, FindingSet, InsertOutcome,
    RedactionMode, RedactionPolicy, Sensitivity, Severity, Subject, SubjectKind, MAX_EVIDENCE,
};
use proptest::prelude::*;

fn code(s: &str) -> FindingCode {
    FindingCode::new(s).unwrap()
}

fn mac(v: &str, s: Sensitivity) -> Subject {
    Subject::new(SubjectKind::MacAddress, v, s).unwrap()
}

#[test]
fn end_to_end_report_is_valid_json_and_redacted() {
    let mut set: FindingSet<8> = FindingSet::new();
    set.insert(
        Finding::new(code("BLE-GATT-002"), Severity::Medium, "Writable characteristic without authentication")
            .with_category(Category::Authentication)
            .with_confidence(Confidence::High)
            .with_subject(mac("02:00:00:00:00:0A", Sensitivity::Personal).with_pseudonym("dev-01").unwrap())
            .with_evidence(EvidenceRef::byte_range(2, 128, 7).unwrap().with_digest([0x11; 32]))
            .unwrap(),
    )
    .unwrap();
    set.insert(
        Finding::new(code("FW-META-001"), Severity::Info, "Image built without version string")
            .with_category(Category::Inventory)
            .with_subject(Subject::new(SubjectKind::Artifact, "image-a.bin", Sensitivity::Public).unwrap()),
    )
    .unwrap();
    set.insert(
        Finding::new(code("SEC-KEY-001"), Severity::Critical, "Key material present in exported config")
            .with_category(Category::Cryptography)
            .with_subject(Subject::new(SubjectKind::Other, "not-a-real-secret", Sensitivity::Secret).unwrap()),
    )
    .unwrap();
    set.sort();

    for policy in [
        RedactionPolicy::PRIVACY_DEFAULT,
        RedactionPolicy::STRICT,
        RedactionPolicy::PSEUDONYMIZE,
    ] {
        let mut out = String::new();
        json::write_finding_set(&mut out, &set, &policy).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["total"], 3);
        assert_eq!(v["max_severity"], "critical");
        assert_eq!(v["findings"][0]["code"], "SEC-KEY-001");
        // The secret is never exported.
        assert!(!out.contains("not-a-real-secret"));
        // The raw MAC is never exported under these policies.
        assert!(!out.contains("02:00:00:00:00:0A"));
        assert_eq!(v["findings"][0]["subject"]["redaction"], "omitted");
    }

    let mut out = String::new();
    json::write_finding_set(&mut out, &set, &RedactionPolicy::PSEUDONYMIZE).unwrap();
    assert!(out.contains("\"value\":\"dev-01\""));
    assert!(out.contains("\"value\":\"image-a.bin\""));
}

#[test]
fn dedup_merges_by_code_and_subject_identity() {
    let mut set: FindingSet<4> = FindingSet::new();
    let a = Finding::new(code("X-1"), Severity::Low, "t")
        .with_subject(mac("02:00:00:00:00:01", Sensitivity::Internal));
    let b = Finding::new(code("X-1"), Severity::High, "t")
        .with_subject(mac("02:00:00:00:00:01", Sensitivity::Personal));
    assert_eq!(set.insert(a), Ok(InsertOutcome::Inserted));
    assert_eq!(set.insert(b), Ok(InsertOutcome::Merged));
    let f = set.get(0).unwrap();
    assert_eq!(f.severity(), Severity::High);
    // Sensitivity is raised to the stricter of the two.
    assert_eq!(f.subject().unwrap().sensitivity(), Sensitivity::Personal);
}

#[test]
fn capacity_exhaustion_counts_rejections() {
    let mut set: FindingSet<1> = FindingSet::new();
    set.insert(Finding::new(code("A"), Severity::Low, "")).unwrap();
    for _ in 0..3 {
        assert_eq!(
            set.insert(Finding::new(code("B"), Severity::Low, "")),
            Err(Error::SetFull)
        );
    }
    assert_eq!(set.rejected(), 3);
    let mut out = String::new();
    json::write_finding_set(&mut out, &set, &RedactionPolicy::STRICT).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["rejected"], 3);
}

#[test]
fn evidence_limit_is_enforced() {
    let mut f = Finding::new(code("A"), Severity::Low, "");
    for i in 0..MAX_EVIDENCE {
        f.push_evidence(EvidenceRef::record(0, i as u64)).unwrap();
    }
    assert_eq!(f.push_evidence(EvidenceRef::record(0, 99)), Err(Error::EvidenceFull));
}

#[test]
fn slice_writer_output_matches_string_output() {
    let f = Finding::new(code("A-1"), Severity::Low, "tab\there")
        .with_subject(mac("02:00:00:00:00:01", Sensitivity::Public));
    let mut s = String::new();
    json::write_finding(&mut s, &f, &RedactionPolicy::STRICT).unwrap();
    let mut buf = [0u8; 512];
    let mut w = SliceWriter::new(&mut buf);
    json::write_finding(&mut w, &f, &RedactionPolicy::STRICT).unwrap();
    assert_eq!(w.as_str(), s);
}

#[test]
fn redaction_mode_matrix() {
    let modes = [
        RedactionMode::Full,
        RedactionMode::Masked,
        RedactionMode::Pseudonymized,
        RedactionMode::Omitted,
    ];
    let sens = [
        Sensitivity::Public,
        Sensitivity::Internal,
        Sensitivity::Personal,
        Sensitivity::Secret,
    ];
    for &mode in &modes {
        for &s in &sens {
            let policy = RedactionPolicy {
                public: mode,
                internal: mode,
                personal: mode,
                secret: mode,
                mask_keep: 4,
            };
            let plain = mac("02:00:00:00:00:01", s);
            let with_p = plain.clone().with_pseudonym("p-1").unwrap();
            for subj in [&plain, &with_p] {
                let eff = policy.effective_mode(subj);
                let rendered = subj.redacted(&policy).to_string();
                match eff {
                    RedactionMode::Full => {
                        assert_ne!(s, Sensitivity::Secret);
                        assert_eq!(rendered, "02:00:00:00:00:01");
                    }
                    RedactionMode::Masked => {
                        assert_ne!(s, Sensitivity::Secret);
                        assert_eq!(rendered, "02:0*:**:**:**:**");
                    }
                    RedactionMode::Pseudonymized => {
                        assert_eq!(rendered, "p-1");
                    }
                    RedactionMode::Omitted => assert_eq!(rendered, ""),
                }
                if mode == RedactionMode::Pseudonymized && subj.pseudonym().is_none() {
                    assert_eq!(eff, RedactionMode::Omitted);
                }
            }
        }
    }
}

proptest! {
    #[test]
    fn escaped_strings_round_trip_through_serde_json(s in any::<String>()) {
        let mut out = String::new();
        json::write_json_string(&mut out, &s).unwrap();
        let back: String = serde_json::from_str(&out).unwrap();
        prop_assert_eq!(back, s);
    }

    #[test]
    fn finding_json_always_parses(
        title_idx in 0usize..3,
        value in "[ -~]{1,64}",
        sev in 0usize..5,
        keep in any::<u8>(),
    ) {
        const TITLES: [&str; 3] = ["plain", "quote\" and \\ backslash", "ctrl \u{1} \u{1f}"];
        let subject = Subject::new(SubjectKind::Ssid, &value, Sensitivity::Personal).unwrap();
        let f = Finding::new(code("P-1"), Severity::ALL[sev], TITLES[title_idx]).with_subject(subject);
        let policy = RedactionPolicy { mask_keep: keep, ..RedactionPolicy::PRIVACY_DEFAULT };
        let mut out = String::new();
        json::write_finding(&mut out, &f, &policy).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        prop_assert_eq!(v["title"].as_str().unwrap(), TITLES[title_idx]);
        let masked = v["subject"]["value"].as_str().unwrap();
        prop_assert_eq!(masked.chars().count(), value.chars().count());
    }

    #[test]
    fn code_validation_never_panics(s in any::<String>()) {
        if let Ok(c) = FindingCode::new(&s) {
            prop_assert_eq!(c.as_str(), s.as_str());
        }
    }
}
