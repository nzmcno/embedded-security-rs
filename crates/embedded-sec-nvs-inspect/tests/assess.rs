//! `assess` on synthetic partitions. Expected finding lists are derived by hand from the
//! documented emission order: page/entry/item findings in flash order, then the posture
//! finding, then per-entry CRC findings (plaintext only), then `NoEmptyPage` /
//! `AnalysisIncomplete`, then cross-item findings in item order.

mod common;

use common::*;
use embedded_sec_nvs_inspect::{
    AnalysisLimit, AuditPolicy, EncryptionPosture, Finding, HeaderIssue, ItemLocation, KeyIssue,
    KeyName, SensitiveCategory, SensitiveKeyRule, Severity, MAX_BLOB_SIZE, PAGE_SIZE,
};

fn loc(page: u32, entry: u8) -> ItemLocation {
    ItemLocation::new(page, entry)
}

fn key(s: &str) -> KeyName {
    KeyName::new(s).unwrap()
}

/// A page whose header CRC is deliberately wrong and whose bytes look random.
fn random_page(seed: usize) -> Vec<u8> {
    let mut b: Vec<u8> = (0..PAGE_SIZE).map(|i| ((i * 131 + seed * 29 + 7) % 251) as u8).collect();
    let bad = !embedded_sec_nvs_inspect::nvs_crc32(&b[4..28]);
    b[28..32].copy_from_slice(&bad.to_le_bytes());
    b
}

// ---------------------------------------------------------------- posture

#[test]
fn clean_partition_reports_only_plaintext() {
    let (findings, report) = run(&clean_partition());
    assert_eq!(findings, vec![Finding::PlaintextEntries { verified: 5 }]);
    assert_eq!(report.posture, EncryptionPosture::Plaintext { verified: 5 });
    assert_eq!(report.items, 5);
    assert_eq!(report.recorded_items, 5);
    assert_eq!(report.item_pages, 1);
    assert_eq!(report.uninitialized_pages, 1);
    assert_eq!(report.unverified_entries, 0);
    assert_eq!(report.empty_entries, 118);
    assert_eq!(report.findings, 1);
    assert_eq!(report.highest_severity, Some(Severity::Medium));
}

#[test]
fn erased_partition_has_no_findings() {
    let bytes = concat(&[erased_page(), erased_page(), erased_page()]);
    let (findings, report) = run(&bytes);
    assert!(findings.is_empty());
    assert_eq!(report.posture, EncryptionPosture::Erased);
    assert_eq!(report.uninitialized_pages, 3);
    assert_eq!(report.highest_severity, None);
}

#[test]
fn encrypted_like_entries_are_summarised_not_listed() {
    let mut p = PageBuilder::active();
    p.unverifiable(6);
    let (findings, report) = run(&concat(&[p.finish(), erased_page()]));
    assert_eq!(findings, vec![Finding::EntriesUnverifiable { unverified: 6 }]);
    assert_eq!(report.posture, EncryptionPosture::EntriesUnverifiable { unverified: 6 });
    assert_eq!(report.items, 0);
}

#[test]
fn flash_encrypted_like_dump_has_no_valid_pages() {
    let (findings, report) = run(&concat(&[random_page(1), random_page(2)]));
    assert_eq!(
        findings,
        vec![
            Finding::PageHeaderCrcMismatch { page: 0 },
            Finding::PageHeaderCrcMismatch { page: 1 },
            Finding::NoValidPages,
        ]
    );
    assert_eq!(report.posture, EncryptionPosture::NoValidPages);
    assert_eq!(report.invalid_pages, 2);
}

#[test]
fn valid_headers_without_entries() {
    let (findings, report) = run(&concat(&[PageBuilder::active().finish(), erased_page()]));
    assert!(findings.is_empty());
    assert_eq!(report.posture, EncryptionPosture::NoWrittenEntries);
}

#[test]
fn plaintext_partition_lists_crc_failures() {
    let mut p = clean_page();
    p.unverifiable(1); // entry 8
    let (findings, report) = run(&concat(&[p.finish(), erased_page()]));
    assert_eq!(
        findings,
        vec![
            Finding::PlaintextEntries { verified: 5 },
            Finding::EntryCrcMismatch { location: loc(0, 8) },
        ]
    );
    assert_eq!(report.unverified_entries, 1);
}

// ---------------------------------------------------------------- sensitive keys

fn wifi_partition() -> Vec<u8> {
    let mut p = PageBuilder::active();
    p.namespace("nvs.net80211", 1); // e0
    p.blob_index(1, "sta.pswd", 64, 1, 0); // e1
    p.variable(1, T_BLOB_DATA, 0, "sta.pswd", &[0u8; 64]); // e2..=e4 (zero-filled, synthetic)
    p.variable(1, T_STR, 0xFF, "sta.ssid", b"SYNTHETIC-SSID\0"); // e5..=e6
    p.primitive(1, T_U8, "ap.authmode", &[0]); // e7
    concat(&[p.finish(), erased_page()])
}

#[test]
fn wifi_keys_reported_by_presence() {
    let (findings, report) = run(&wifi_partition());
    assert_eq!(
        findings,
        vec![
            Finding::PlaintextEntries { verified: 5 },
            Finding::SensitiveKeyPresent {
                location: loc(0, 1),
                namespace: 1,
                key: key("sta.pswd"),
                category: SensitiveCategory::WifiPassphrase,
            },
            Finding::SensitiveKeyPresent {
                location: loc(0, 5),
                namespace: 1,
                key: key("sta.ssid"),
                category: SensitiveCategory::NetworkIdentifier,
            },
        ]
    );
    assert_eq!(report.highest_severity, Some(Severity::High));
}

#[test]
fn builtin_rules_can_be_disabled() {
    let policy = AuditPolicy::new().with_builtin_sensitive_keys(false);
    let (findings, _) = run_with(&wifi_partition(), &policy, 64);
    assert_eq!(findings, vec![Finding::PlaintextEntries { verified: 5 }]);
}

#[test]
fn caller_rules_and_namespace_scoping() {
    let mut p = PageBuilder::active();
    p.namespace("app", 1); // e0
    p.variable(1, T_STR, 0xFF, "api_token", b"synthetic\0"); // e1..=e2
    p.primitive(1, T_U8, "sta.pswd", &[0]); // e3: Wi-Fi key name, wrong namespace
    let bytes = concat(&[p.finish(), erased_page()]);
    let rules = [SensitiveKeyRule::new("app", "api_token", SensitiveCategory::Credential)];
    let policy = AuditPolicy::new().with_sensitive_keys(&rules);
    let (findings, _) = run_with(&bytes, &policy, 64);
    assert_eq!(
        findings,
        vec![
            Finding::PlaintextEntries { verified: 3 },
            Finding::SensitiveKeyPresent {
                location: loc(0, 1),
                namespace: 1,
                key: key("api_token"),
                category: SensitiveCategory::Credential,
            },
        ]
    );
}

// ---------------------------------------------------------------- pages

#[test]
fn corrupt_and_invalid_states() {
    for (state, expected) in [
        (STATE_CORRUPT, Finding::PageMarkedCorrupt { page: 0 }),
        (0x1234_5678, Finding::InvalidPageState { page: 0, raw: 0x1234_5678 }),
        (0, Finding::InvalidPageState { page: 0, raw: 0 }),
    ] {
        let page = PageBuilder::new(state, 0, VERSION_2).finish();
        let (findings, report) = run(&concat(&[page, erased_page()]));
        assert_eq!(findings, vec![expected, Finding::NoValidPages]);
        assert_eq!(report.invalid_pages, 1);
    }
}

#[test]
fn freeing_page_is_read_and_flagged() {
    let mut p = PageBuilder::new(STATE_FREEING, 4, VERSION_2);
    p.namespace("app", 1);
    p.primitive(1, T_U8, "k", &[1]);
    let (findings, _) = run(&concat(&[p.finish(), erased_page()]));
    assert_eq!(
        findings,
        vec![Finding::PageFreeing { page: 0 }, Finding::PlaintextEntries { verified: 2 }]
    );
}

#[test]
fn uninitialized_header_with_data() {
    let mut page = erased_page();
    page[64 + 10] = 0x00;
    let (findings, _) = run(&concat(&[page, erased_page()]));
    assert_eq!(
        findings,
        vec![Finding::UninitializedPageNotErased { page: 0 }, Finding::NoValidPages]
    );
}

#[test]
fn unknown_version_page_is_not_read() {
    let mut p = PageBuilder::new(STATE_FULL, 0, 0xFD);
    p.namespace("app", 1);
    let (findings, report) = run(&concat(&[p.finish(), erased_page()]));
    assert_eq!(
        findings,
        vec![Finding::UnknownVersion { page: 0, raw: 0xFD }, Finding::NoValidPages]
    );
    assert_eq!(report.items, 0);
}

#[test]
fn unknown_version_is_reported_in_any_state() {
    // ESP-IDF checks the version before the state, so each of these blocks the mount.
    for (state, expected) in [
        (STATE_CORRUPT, Finding::PageMarkedCorrupt { page: 0 }),
        (0x1234_5678, Finding::InvalidPageState { page: 0, raw: 0x1234_5678 }),
        (0, Finding::InvalidPageState { page: 0, raw: 0 }),
        (STATE_FREEING, Finding::PageFreeing { page: 0 }),
    ] {
        let page = PageBuilder::new(state, 0, 0xFD).finish();
        let (findings, report) = run(&concat(&[page, erased_page()]));
        assert_eq!(
            findings,
            vec![Finding::UnknownVersion { page: 0, raw: 0xFD }, expected, Finding::NoValidPages]
        );
        assert_eq!(report.invalid_pages, 1);
        assert_eq!(report.highest_severity, Some(Severity::High));
    }
}

#[test]
fn version_is_not_judged_where_esp_idf_ignores_it() {
    // Uninitialized state: only the erased check applies.
    let uninit = PageBuilder::new(STATE_UNINIT, 0, 0xFD).finish();
    let (findings, _) = run(&concat(&[uninit, erased_page()]));
    assert_eq!(
        findings,
        vec![Finding::UninitializedPageNotErased { page: 0 }, Finding::NoValidPages]
    );
    // Header CRC failure: the version byte is not trusted.
    let mut bad = PageBuilder::new(STATE_FULL, 0, 0xFD).finish();
    bad[28] ^= 0x01;
    let (findings, _) = run(&concat(&[bad, erased_page()]));
    assert_eq!(
        findings,
        vec![Finding::PageHeaderCrcMismatch { page: 0 }, Finding::NoValidPages]
    );
}

#[test]
fn version_1_page_is_read() {
    let mut p = PageBuilder::new(STATE_FULL, 0, VERSION_1);
    p.namespace("app", 1);
    p.variable(1, T_BLOB_V1, 0xFF, "old", &[0x55; 20]);
    let (findings, _) = run(&concat(&[p.finish(), erased_page()]));
    assert_eq!(findings, vec![Finding::PlaintextEntries { verified: 2 }]);
}

#[test]
fn reserved_header_bytes() {
    let mut p = PageBuilder::active();
    p.namespace("app", 1);
    p.primitive(1, T_U8, "k", &[1]);
    p.bytes[9] = 0x00;
    p.fix_header_crc();
    let (findings, _) = run(&concat(&[p.finish(), erased_page()]));
    assert_eq!(
        findings,
        vec![
            Finding::HeaderReservedNotErased { page: 0 },
            Finding::PlaintextEntries { verified: 2 },
        ]
    );
}

#[test]
fn two_active_pages() {
    let mut a = PageBuilder::new(STATE_ACTIVE, 0, VERSION_2);
    a.namespace("app", 1);
    a.primitive(1, T_U8, "a", &[1]);
    let mut b = PageBuilder::new(STATE_ACTIVE, 1, VERSION_2);
    b.primitive(1, T_U8, "b", &[1]);
    let (findings, _) = run(&concat(&[a.finish(), b.finish(), erased_page()]));
    assert_eq!(
        findings,
        vec![
            Finding::MultipleActivePages { first: 0, second: 1 },
            Finding::PlaintextEntries { verified: 3 },
        ]
    );
}

#[test]
fn no_spare_page() {
    let (findings, _) = run(&clean_page().finish());
    assert_eq!(
        findings,
        vec![Finding::PlaintextEntries { verified: 5 }, Finding::NoEmptyPage]
    );
}

#[test]
fn page_limit() {
    let policy = AuditPolicy::new().with_max_pages(1);
    let (findings, report) = run_with(&clean_partition(), &policy, 64);
    assert_eq!(
        findings,
        vec![
            Finding::PlaintextEntries { verified: 5 },
            Finding::AnalysisIncomplete { limit: AnalysisLimit::PageLimit, skipped: 1 },
        ]
    );
    assert_eq!((report.pages_examined, report.pages_skipped), (1, 1));
}

#[test]
fn zero_page_limit() {
    let policy = AuditPolicy::new().with_max_pages(0);
    let (findings, report) = run_with(&clean_partition(), &policy, 64);
    assert_eq!(
        findings,
        vec![Finding::AnalysisIncomplete { limit: AnalysisLimit::PageLimit, skipped: 2 }]
    );
    assert_eq!(report.posture, EncryptionPosture::Erased);
}

#[test]
fn scratch_capacity() {
    let (findings, report) = run_with(&clean_partition(), &AuditPolicy::new(), 2);
    assert_eq!(
        findings,
        vec![
            Finding::PlaintextEntries { verified: 5 },
            Finding::AnalysisIncomplete { limit: AnalysisLimit::ScratchFull, skipped: 3 },
        ]
    );
    assert_eq!(report.recorded_items, 2);
    let (findings, _) = run_with(&clean_partition(), &AuditPolicy::new(), 0);
    assert_eq!(
        findings,
        vec![
            Finding::PlaintextEntries { verified: 5 },
            Finding::AnalysisIncomplete { limit: AnalysisLimit::ScratchFull, skipped: 5 },
        ]
    );
}

// ---------------------------------------------------------------- entries

fn ns_page() -> PageBuilder {
    let mut p = PageBuilder::active();
    p.namespace("app", 1); // entry 0
    p
}

fn run_page(p: PageBuilder) -> Vec<Finding> {
    run(&concat(&[p.finish(), erased_page()])).0
}

#[test]
fn illegal_bitmap_state() {
    let mut p = ns_page();
    p.primitive(1, T_U8, "k", &[1]);
    p.set_state(2, BITS_ILLEGAL);
    assert_eq!(
        run_page(p),
        vec![
            Finding::EntryIllegalState { location: loc(0, 2) },
            Finding::PlaintextEntries { verified: 2 },
        ]
    );
}

#[test]
fn half_written_empty_entry() {
    let mut p = ns_page();
    p.entry_mut(5)[0] = 0x01; // bitmap still says empty
    assert_eq!(
        run_page(p),
        vec![
            Finding::EmptyEntryNotErased { location: loc(0, 5) },
            Finding::PlaintextEntries { verified: 1 },
        ]
    );
}

#[test]
fn empty_entry_check_covers_all_bytes_and_full_pages() {
    // Documented as stricter than ESP-IDF, which skips FULL pages and reads only the
    // first 4 bytes of an entry.
    let mut p = PageBuilder::new(STATE_FULL, 0, VERSION_2);
    p.namespace("app", 1);
    p.entry_mut(5)[20] = 0x01; // first word still erased
    assert_eq!(
        run_page(p),
        vec![
            Finding::EmptyEntryNotErased { location: loc(0, 5) },
            Finding::PlaintextEntries { verified: 1 },
        ]
    );
}

#[test]
fn unknown_item_type() {
    let mut p = ns_page();
    p.put_header(1, 1, 0x99, 1, 0xFF, b"x", u8_data(1));
    assert_eq!(
        run_page(p),
        vec![
            Finding::EntryUnknownType { location: loc(0, 1), raw: 0x99 },
            Finding::PlaintextEntries { verified: 2 },
        ]
    );
}

#[test]
fn span_overflow_at_page_end() {
    let mut p = ns_page();
    // Entry 125 claims 10 bytes (span 2) but no entry follows it.
    p.put_header(125, 1, T_STR, 2, 0xFF, b"s", var_data(10));
    assert_eq!(
        run_page(p),
        vec![
            Finding::EntrySpanOverflow { location: loc(0, 125), span: 2 },
            Finding::PlaintextEntries { verified: 2 },
        ]
    );
}

#[test]
fn span_larger_than_remaining_entries() {
    let mut p = ns_page();
    // Entry 124, size 0, span 5: remaining = 2.
    p.put_header(124, 1, T_STR, 5, 0xFF, b"s", var_data(0));
    assert_eq!(
        run_page(p),
        vec![
            Finding::EntrySpanOverflow { location: loc(0, 124), span: 5 },
            Finding::PlaintextEntries { verified: 2 },
        ]
    );
}

#[test]
fn span_size_mismatch() {
    let mut p = ns_page();
    // Size 10 needs span 2; header says 3. Entries 2 and 3 stay empty and erased.
    p.put_header(1, 1, T_STR, 3, 0xFF, b"s", var_data(10));
    assert_eq!(
        run_page(p),
        vec![
            Finding::EntryInconsistent { location: loc(0, 1), issue: HeaderIssue::SpanSizeMismatch },
            Finding::PlaintextEntries { verified: 2 },
        ]
    );
}

#[test]
fn blob_data_without_chunk_index() {
    let mut p = ns_page();
    p.variable(1, T_BLOB_DATA, 0xFF, "b", &[]); // size 0, span 1
    assert_eq!(
        run_page(p),
        vec![
            Finding::EntryInconsistent { location: loc(0, 1), issue: HeaderIssue::ChunkIndexInvalid },
            Finding::PlaintextEntries { verified: 2 },
        ]
    );
}

#[test]
fn blob_index_too_large() {
    let mut p = ns_page();
    p.blob_index(1, "b", MAX_BLOB_SIZE + 1, 1, 0);
    assert_eq!(
        run_page(p),
        vec![
            Finding::EntryInconsistent {
                location: loc(0, 1),
                issue: HeaderIssue::BlobIndexSizeTooLarge
            },
            Finding::PlaintextEntries { verified: 2 },
        ]
    );
}

#[test]
fn span_entries_not_written() {
    let mut p = ns_page();
    p.variable(1, T_STR, 0xFF, "s", b"abc\0"); // entries 1..=2
    p.set_state(2, BITS_EMPTY);
    assert_eq!(
        run_page(p),
        vec![
            Finding::EntryInconsistent { location: loc(0, 1), issue: HeaderIssue::SpanNotWritten },
            Finding::EmptyEntryNotErased { location: loc(0, 2) }, // payload bytes remain
            Finding::PlaintextEntries { verified: 2 },
        ]
    );
}

#[test]
fn payload_crc_mismatch() {
    let mut p = ns_page();
    p.variable(1, T_STR, 0xFF, "s", b"abc\0");
    p.entry_mut(2)[1] = b'X';
    assert_eq!(
        run_page(p),
        vec![
            Finding::VariableDataCrcMismatch { location: loc(0, 1), key: key("s") },
            Finding::PlaintextEntries { verified: 2 },
        ]
    );
}

#[test]
fn invalid_key_field() {
    let mut p = ns_page();
    p.put_header(1, 1, T_U8, 1, 0xFF, b"0123456789abcdef", u8_data(1));
    assert_eq!(
        run_page(p),
        vec![
            Finding::KeyInvalid { location: loc(0, 1), issue: KeyIssue::NotTerminated },
            Finding::PlaintextEntries { verified: 2 },
        ]
    );
}

// ---------------------------------------------------------------- cross-item

#[test]
fn undefined_namespace_index() {
    let mut p = PageBuilder::active();
    p.primitive(7, T_U8, "k", &[1]);
    p.primitive(7, T_U8, "j", &[1]);
    assert_eq!(
        run_page(p),
        vec![
            Finding::PlaintextEntries { verified: 2 },
            Finding::UnknownNamespaceIndex { location: loc(0, 0), namespace: 7 },
        ]
    );
}

#[test]
fn duplicate_key_across_pages() {
    let mut a = PageBuilder::new(STATE_FULL, 0, VERSION_2);
    a.namespace("app", 1);
    a.primitive(1, T_U8, "k", &[1]); // (0, 1)
    let mut b = PageBuilder::new(STATE_ACTIVE, 1, VERSION_2);
    b.primitive(1, T_U8, "k", &[2]); // (1, 0)
    let (findings, _) = run(&concat(&[a.finish(), b.finish(), erased_page()]));
    assert_eq!(
        findings,
        vec![
            Finding::PlaintextEntries { verified: 3 },
            Finding::DuplicateKey {
                namespace: 1,
                key: key("k"),
                first: loc(0, 1),
                second: loc(1, 0),
            },
        ]
    );
}

#[test]
fn duplicates_in_freeing_page_are_ignored() {
    let mut a = PageBuilder::new(STATE_FREEING, 0, VERSION_2);
    a.namespace("app", 1);
    a.primitive(1, T_U8, "k", &[1]);
    let mut b = PageBuilder::new(STATE_ACTIVE, 1, VERSION_2);
    b.namespace("app", 1);
    b.primitive(1, T_U8, "k", &[1]);
    let (findings, _) = run(&concat(&[a.finish(), b.finish(), erased_page()]));
    assert_eq!(
        findings,
        vec![Finding::PageFreeing { page: 0 }, Finding::PlaintextEntries { verified: 4 }]
    );
}

#[test]
fn orphan_blob_chunk() {
    let mut p = ns_page();
    p.variable(1, T_BLOB_DATA, 0, "b", b"data");
    assert_eq!(
        run_page(p),
        vec![
            Finding::PlaintextEntries { verified: 2 },
            Finding::OrphanBlobChunk {
                location: loc(0, 1),
                namespace: 1,
                key: key("b"),
                chunk_index: 0,
            },
        ]
    );
}

#[test]
fn missing_blob_chunk() {
    let mut p = ns_page();
    p.blob_index(1, "b", 40, 2, 0); // entry 1
    p.variable(1, T_BLOB_DATA, 0, "b", &blob_payload()); // chunk 0 only
    assert_eq!(
        run_page(p),
        vec![
            Finding::PlaintextEntries { verified: 3 },
            Finding::BlobChunksMissing {
                location: loc(0, 1),
                namespace: 1,
                key: key("b"),
                missing: 1,
                expected: 2,
            },
        ]
    );
}

#[test]
fn blob_size_mismatch() {
    let mut p = ns_page();
    p.blob_index(1, "b", 50, 1, 0);
    p.variable(1, T_BLOB_DATA, 0, "b", &blob_payload()); // 40 bytes
    assert_eq!(
        run_page(p),
        vec![
            Finding::PlaintextEntries { verified: 3 },
            Finding::BlobSizeMismatch {
                location: loc(0, 1),
                namespace: 1,
                key: key("b"),
                declared: 50,
                found: 40,
            },
        ]
    );
}

#[test]
fn multi_page_blob_with_version_offset_is_clean() {
    let mut a = PageBuilder::new(STATE_FULL, 0, VERSION_2);
    a.namespace("app", 1);
    a.blob_index(1, "b", 72, 2, 0x80); // chunks 0x80 and 0x81
    a.variable(1, T_BLOB_DATA, 0x80, "b", &blob_payload()); // 40 bytes
    let mut b = PageBuilder::new(STATE_ACTIVE, 1, VERSION_2);
    b.variable(1, T_BLOB_DATA, 0x81, "b", &[0x5A; 32]); // 32 bytes
    let (findings, _) = run(&concat(&[a.finish(), b.finish(), erased_page()]));
    assert_eq!(findings, vec![Finding::PlaintextEntries { verified: 4 }]);
}

// ---------------------------------------------------------------- non-disclosure

#[test]
fn values_never_appear_in_output() {
    let mut p = ns_page();
    p.variable(1, T_STR, 0xFF, "s", b"TOPSECRET-SYNTHETIC\0"); // entries 1..=2
    p.primitive(1, T_U32, "n", &0xDEAD_BEEFu32.to_le_bytes()); // entry 3
    p.variable(1, T_STR, 0xFF, "t", b"TOPSECRET-SYNTHETIC-2\0"); // entries 4..=5
    p.entry_mut(4)[5] ^= 0x01; // break the header CRC of "t": its payload becomes unverified
    p.variable(1, T_BLOB_DATA, 0, "orphan", b"TOPSECRET-SYNTHETIC-3"); // orphan chunk
    let bytes = concat(&[p.finish(), erased_page()]);
    let (findings, report) = run(&bytes);
    assert!(findings.contains(&Finding::EntryCrcMismatch { location: loc(0, 4) }));
    let summary = embedded_sec_nvs_inspect::summarize::<4>(
        &embedded_sec_nvs_inspect::parse_partition(&bytes).unwrap(),
        64,
    );
    let mut texts = vec![format!("{report:?}"), format!("{summary:?}")];
    for f in &findings {
        texts.push(format!("{f:?}"));
        texts.push(format!("{f}"));
    }
    for t in &texts {
        for needle in ["TOPSECRET", "deadbeef", "DEADBEEF", "3735928559", "de ad be ef"] {
            assert!(!t.contains(needle), "{needle} leaked in {t}");
        }
    }
}

#[test]
fn crafted_payload_after_inconsistent_header_is_withheld() {
    // Positive control: on its own the fixture passes the item CRC and is decoded, so the
    // needles below do detect a disclosure.
    let mut control = ns_page();
    control.put_raw(1, &secret_entry());
    let control = concat(&[control.finish(), erased_page()]);
    assert_eq!(item_entries(&control), [0, 1]);
    assert!(rendered_outputs(&control).iter().any(|t| t.contains("LEAK")));

    let mut p = ns_page(); // e0
    // e1: CRC-valid string header, 10 bytes (needs span 2) but span 3.
    p.put_header(1, 1, T_STR, 3, 0xFF, b"hdr", var_data(10));
    p.put_raw(2, &secret_entry());
    p.put_raw(3, &[0x5A; 32]);
    p.put_header(4, 1, T_U8, 1, 0xFF, b"after", u8_data(1)); // real item past the claim
    let bytes = concat(&[p.finish(), erased_page()]);
    let (findings, report) = run(&bytes);
    assert_eq!(
        findings,
        vec![
            Finding::EntryInconsistent { location: loc(0, 1), issue: HeaderIssue::SpanSizeMismatch },
            Finding::EntriesWithheld { location: loc(0, 1), withheld: 2 },
            Finding::PlaintextEntries { verified: 3 },
        ]
    );
    assert_eq!((report.items, report.withheld_entries, report.unverified_entries), (3, 2, 0));
    assert_eq!(item_entries(&bytes), [0, 1, 4]);
    assert_secret_not_disclosed(&bytes);
}

#[test]
fn every_kind_of_inconsistent_header_claims_its_entries() {
    // Each header at entry 1 claims entries 1..=3: by its span field, or for a string
    // with span 1 by its size (64 bytes -> ceil(64/32) + 1 = 3).
    for (ty, span, data) in [
        (0x99, 3, u8_data(1)),          // unknown type
        (T_U8, 3, u8_data(1)),          // primitive with span != 1
        (T_BLOB_IDX, 3, [0; 8]),        // blob index with span != 1
        (T_BLOB_DATA, 3, var_data(64)), // blob data without a chunk index (0xFF below)
        (T_STR, 1, var_data(64)),       // span too small for the size
    ] {
        let mut p = ns_page();
        p.put_header(1, 1, ty, span, 0xFF, b"hdr", data);
        p.put_raw(2, &secret_entry());
        p.put_raw(3, &secret_entry());
        p.put_header(4, 1, T_U8, 1, 0xFF, b"after", u8_data(1));
        let bytes = concat(&[p.finish(), erased_page()]);
        let (findings, _) = run(&bytes);
        assert!(
            findings.contains(&Finding::EntriesWithheld { location: loc(0, 1), withheld: 2 }),
            "type {ty:#04x}: {findings:?}"
        );
        assert_eq!(item_entries(&bytes), [0, 1, 4], "type {ty:#04x}");
        assert_secret_not_disclosed(&bytes);
    }
}

#[test]
fn partly_written_span_is_withheld() {
    let mut p = ns_page();
    let payload = [secret_entry(), [0x5A; 32]].concat();
    p.variable(1, T_STR, 0xFF, "s", &payload); // entries 1..=3
    p.set_state(3, BITS_ERASED);
    p.primitive(1, T_U8, "after", &[1]); // entry 4
    let bytes = concat(&[p.finish(), erased_page()]);
    let (findings, _) = run(&bytes);
    assert_eq!(
        findings,
        vec![
            Finding::EntryInconsistent { location: loc(0, 1), issue: HeaderIssue::SpanNotWritten },
            Finding::EntriesWithheld { location: loc(0, 1), withheld: 1 },
            Finding::PlaintextEntries { verified: 3 },
        ]
    );
    assert_eq!(item_entries(&bytes), [0, 1, 4]);
    assert_secret_not_disclosed(&bytes);
}

#[test]
fn withheld_header_extends_the_run_over_its_own_payload() {
    let mut p = ns_page();
    p.put_header(1, 1, T_STR, 3, 0xFF, b"hdr", var_data(10)); // claims 1..=3
    p.put_raw(2, &secret_entry());
    // A real string whose head is inside the claim and whose value (4..=5) is past it.
    // ESP-IDF steps from 3 to 6, so entry 4 must not be read as a header either.
    p.skip_to(3);
    let payload = [secret_entry(), [0x5A; 32]].concat();
    p.variable(1, T_STR, 0xFF, "real", &payload);
    p.primitive(1, T_U8, "after", &[1]); // entry 6
    let bytes = concat(&[p.finish(), erased_page()]);
    let (findings, _) = run(&bytes);
    assert_eq!(
        findings,
        vec![
            Finding::EntryInconsistent { location: loc(0, 1), issue: HeaderIssue::SpanSizeMismatch },
            Finding::EntriesWithheld { location: loc(0, 1), withheld: 4 },
            Finding::PlaintextEntries { verified: 3 },
        ]
    );
    assert_eq!(item_entries(&bytes), [0, 1, 6]);
    assert_secret_not_disclosed(&bytes);
}

#[test]
fn crafted_header_cannot_hide_items_silently() {
    let mut p = ns_page();
    p.put_header(1, 1, T_STR, 100, 0xFF, b"hdr", var_data(10)); // claims 1..=100
    p.skip_to(2);
    for name in ["a", "b", "c", "d", "e"] {
        p.primitive(1, T_U8, name, &[1]); // entries 2..=6
    }
    p.skip_to(101);
    p.primitive(1, T_U8, "after", &[1]);
    assert_eq!(
        run_page(p),
        vec![
            Finding::EntryInconsistent { location: loc(0, 1), issue: HeaderIssue::SpanSizeMismatch },
            Finding::EntriesWithheld { location: loc(0, 1), withheld: 5 },
            Finding::PlaintextEntries { verified: 3 },
        ]
    );
}

#[test]
fn claim_past_the_page_end_does_not_reach_the_next_page() {
    let mut a = PageBuilder::new(STATE_FULL, 0, VERSION_2);
    a.namespace("app", 1);
    a.put_header(124, 1, T_STR, 255, 0xFF, b"hdr", var_data(10)); // clamped to 124..=125
    a.put_raw(125, &secret_entry());
    let mut b = PageBuilder::new(STATE_ACTIVE, 1, VERSION_2);
    b.primitive(1, T_U8, "k", &[1]);
    let bytes = concat(&[a.finish(), b.finish(), erased_page()]);
    let (findings, _) = run(&bytes);
    assert_eq!(
        findings,
        vec![
            Finding::EntrySpanOverflow { location: loc(0, 124), span: 255 },
            Finding::EntriesWithheld { location: loc(0, 124), withheld: 1 },
            Finding::PlaintextEntries { verified: 3 },
        ]
    );
    assert_secret_not_disclosed(&bytes);
}

#[test]
fn redacted_findings_hide_keys() {
    let (findings, _) = run(&wifi_partition());
    for f in &findings {
        let hidden = format!("{}", f.display(embedded_sec_nvs_inspect::KeyRedaction::Hidden));
        assert!(!hidden.contains("sta."), "{hidden}");
    }
}

#[test]
fn key_partition_posture() {
    use embedded_sec_nvs_inspect::{assess_key_partition, nvs_crc32, KeyPartitionState};
    let mut keys = vec![0x11u8; 32];
    keys.extend_from_slice(&[0x22u8; 32]);
    let crc = nvs_crc32(&keys);
    keys.extend_from_slice(&crc.to_le_bytes());
    keys.resize(4096, 0xFF);
    assert_eq!(assess_key_partition(&keys), Ok(KeyPartitionState::PlaintextKeys));
    assert_eq!(
        assess_key_partition(&keys).ok().and_then(KeyPartitionState::finding),
        Some(Finding::KeyPartitionPlaintext)
    );
    assert_eq!(assess_key_partition(&[0xFF; 4096]), Ok(KeyPartitionState::Uninitialized));
}
