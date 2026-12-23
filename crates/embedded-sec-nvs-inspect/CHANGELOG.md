# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- NVS page/entry/item decoding, ROM-semantics CRC-32, `assess` findings and encryption
  posture, `summarize`, `assess_key_partition`, key redaction, fuzz target.
- Static review (reviewer-27, 2026-12-19): added hand-derived single-byte CRC tests;
  cross-check cost documented more precisely. No API change.
- Follow-up (followup-05, 2026-12-23):
  - Entries claimed by a CRC-valid but inconsistent header are withheld instead of being
    decoded, so value bytes can no longer appear as a key, type or size there. New
    `EntryRecord::Withheld`, `Finding::EntriesWithheld`, `AuditReport::withheld_entries`
    and `Summary::withheld_entries`.
  - Behaviour change: after `HeaderIssue::SpanNotWritten` the iterator yields each claimed
    entry instead of skipping them, and `Item::entries_used` returns 1.
  - `Entries` has a hand-written `Debug` that prints only the page and position.
  - `UnknownVersion` is reported for every page with a valid header CRC, also when the
    state is corrupt or undefined, and now precedes the state finding.
  - Documented that `EmptyEntryNotErased` is stricter than ESP-IDF, and that float/double
    item types were first released in ESP-IDF v6.1.
