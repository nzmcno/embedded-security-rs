# Changelog

## Unreleased

- Added (followup-02, feature `serde`): opt-in `RedactedRecord<'a>` (`new(&rec, ExportOptions)` and `preset(&rec)`) serializes a record using the same `ExportOptions` as the JSON Lines exporter. Addresses are prefix-truncated per the caller's `AddressRedaction`. Banner bytes are replaced by `banner_len` and `banner_truncated` when banners are excluded, with no digest. `Debug` shows only the options. The existing `Serialize for ServiceRecord`/`ServiceKey` is unchanged and now documented as emitting raw values. New test file `tests/serde_redacted.rs` uses a minimal in-test serializer, so no new dev-dependency.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Bounded, sorted `Inventory<N>` of authorization-tagged service records with merge (`Inserted`/`Updated`/`Refreshed`/`Stale`), query, expiry, diff and JSON Lines export with escaping and address prefix redaction.
- Optional `serde` feature (hand-written `Serialize`).
