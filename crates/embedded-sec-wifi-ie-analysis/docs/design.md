# Design

## Problem

Walk an IEEE 802.11 information-element region supplied by the caller and report structural problems as typed findings, with no heap, no panics and bounded work, so that a microcontroller can pre-screen received Beacon / Probe Response bodies before deeper analysis.

## Non-goals

Frame/MAC-header parsing, element semantics (RSN, HT/VHT/HE fields, rates), frame construction or transmission, DMG/S1G/mesh rules.

## Evidence of gap (links, date checked)

Checked 2026-12-19; see `../../specifications/wifi-ie-analysis.md` for the full table.

- `ieee80211` 0.5.9 — https://github.com/Frostie314159/ieee80211-rs — no_std typed parser, no validation findings, MSRV 1.87 / edition 2024.
- `libwifi` 0.5.0 — https://github.com/nukesor/libwifi — std + heap.
- `radiochron` 0.6.0 — https://github.com/sergii-ziborov/radiochron — alloc-based IE summary, silent truncation handling.
- `packet-dissector-ieee80211` 0.6.3 — dissection tree, not validation.

Negative search results are not proof of absence.

## Public API

Layer 1 (data): `Elements` iterator → `Element` views; `ElementId`, `ExtElementId`, `LengthRule`, `Oui`; `Error`.
Layer 2 (analysis): `ValidationConfig` → `validate_with` (streaming sink) / `validate::<N>` (fixed-capacity `Report<N>`); `Finding`, `FindingKind`, `Severity`, `Summary`.

No traits are introduced; the sink is a plain `FnMut(Finding)`.

## Input/output formats

Input is the IE region: `[ID][Length][Length octets]*`. ID 255 carries an Element ID Extension as the first information octet (IEEE 802.11-2020 clause 9.4.2.1). Output views borrow the input.

## Invariants

- No indexing on input-derived offsets; `get`, `split_first`, `first_chunk` and saturating arithmetic only.
- Iterator: at most `limit` `Ok` items, at most one `Err`, then fused. `offset()` equals the octets covered by yielded elements.
- Validation: one finding per (element occurrence, rule). Duplicate occurrences are not order-checked (avoids double reporting). `MissingMandatoryElement` only when `Summary::complete`.
- `Summary::finding_count == report.findings().len() + report.dropped()` (until either counter saturates at `u16::MAX`).

## Resource limits (estimates)

- Default budget: 256 elements (`DEFAULT_MAX_ELEMENTS`). Upper bound on loop iterations: `min(limit, len/2) + 1`.
- Stack: `OctetSet` × 2 = 64 bytes, plus emitter/state ≈ 40 bytes.
- `Report<N>`: `N × size_of::<Finding>()` (≈ 24 bytes on 32-bit, estimate) + summary.

## Error model

`Error` is returned only by the iterator (`TruncatedHeader`, `TruncatedBody`, `ElementLimit`), all `Copy` with offsets and IDs. Validation never fails; it converts the iterator error into a finding and marks the summary incomplete.

## Dependencies and features

No dependencies. `alloc`/`std` features exist for skeleton conformity; `std` is used by tests. Dev-dependency `proptest` (host only). A feature-gated `ieee80211` bridge was rejected because that crate's MSRV (1.87) exceeds this package's (1.81).

## Threat model

- Adversarial input (spoofed or fuzzed beacons): bounded parsing, no panics, fused iterator, element budget.
- Information leakage: `Element` and `Elements` have redacting `Debug` (no body bytes); findings carry IDs, lengths, channels and offsets only — never SSID bytes.
- Misinterpretation: ordering findings are `Advisory`; severities are fixed per kind and documented.

## Open questions

- Should severities become caller-configurable like in `embedded-sec-wifi-security-profile`?
- Extend the named element set (e.g. HE 6 GHz, EHT, Multi-Link) once IDs are verified against the current standard text.
- Whether to add an optional `ieee80211` bridge once this repository's MSRV floor moves to ≥ 1.87.
