# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `Inventory<N>` keyed by BSSID with sorted storage, `RejectNew` / `EvictLeastRecentlySeen` policies, age expiry.
- `Bssid`/`Ssid` with redacting `Debug`; locally-administered bit detection; hidden-SSID detection.
- Export policies (BSSID masking, SSID suppression) and optional HMAC-SHA256 pseudonyms (`pseudonymize`).
- Static review (reviewer-01, 2026-12-19): THIRD_PARTY_NOTICES now lists transitive `subtle` (BSD-3-Clause) and `generic-array` (MIT) correctly. No code changes.
