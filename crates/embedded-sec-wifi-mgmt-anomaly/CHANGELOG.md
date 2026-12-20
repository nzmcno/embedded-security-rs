# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Minimal receive-only management-frame parser (header, HT Control, FCS stripping, teardown and beacon/probe-response bodies, SSID/DS/RSN/MMIE elements).
- `Detector<BSS, TX, W, RC>` with sliding-window teardown and group-teardown flood detection, PMF unprotected-teardown check, allowlist-based evil-twin checks, TSF/DS/interval/security beacon anomalies, reason-code histogram, deterministic LRU eviction and expiry, clock reorder/reset handling.
- Redacting `Debug`/`Display` for addresses, SSIDs and findings.
- Unit, integration, property tests and a fuzz target authored (not run).
- Static review (reviewer-28): `Policy::network_for_ssid` no longer matches over-long (> 32 octet) SSIDs, as `KnownNetwork::ssid` documents.
