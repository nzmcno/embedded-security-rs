# Changelog

## Unreleased

- Tests: two `max_entries_boundary` tests kept a `PartitionTable` borrowed from a dropped temporary `Vec` (E0716); the bytes are now bound to a local first (found by a coordinator text scan, not by compilation).
- Docs (followup-02): `THIRD_PARTY_NOTICES.md` lists the expected transitive RustCrypto/utility set for `md-5` 0.10, with licenses from the crates.io API (unresolved until `cargo tree` runs).

## 0.1.0 — unreleased

- Initial experimental source (agent-09). Not compiled, tests not run, hardware compatibility unverified.
