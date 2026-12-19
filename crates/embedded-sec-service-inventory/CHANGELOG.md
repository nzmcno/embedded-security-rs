# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Bounded, sorted `Inventory<N>` of authorization-tagged service records with merge (`Inserted`/`Updated`/`Refreshed`/`Stale`), query, expiry, diff and JSON Lines export with escaping and address prefix redaction.
- Optional `serde` feature (hand-written `Serialize`).
