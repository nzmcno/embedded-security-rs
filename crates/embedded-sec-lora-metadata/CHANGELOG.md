# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- PHYPayload parser (MHDR, data messages, join-request, join-accept, 1.1 rejoin-request, proprietary, RFU).
- FOpts MAC command iterator for the LoRaWAN 1.0.4 CID table.
- `Analyzer<D, E, W>` with bounded FCnt and DevNonce tables and typed findings.
- Static review (reviewer-18, 2026-12-19): `Reader::position` gated behind `#[cfg(test)]`. It was only used by unit tests, so non-test builds raised a dead-code warning that would fail `clippy -D warnings`.
