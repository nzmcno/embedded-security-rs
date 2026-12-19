# Specification: embedded-sec-wifi-ie-analysis

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE (validation layer; no existing crate supplies bounded, heap-free structural findings) |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-01 |

## Problem

Receive-only Wi-Fi assessment tools on microcontrollers obtain the information-element (IE) region of Beacon and Probe Response frame bodies (the bytes after the fixed Timestamp / Beacon Interval / Capability Information fields). Before any semantic analysis, that region must be walked safely and checked for structural problems: truncated elements, repeated singleton elements, over-long SSIDs, invalid DSSS channels, elements whose length contradicts the standard, element-ID extension elements without an extension ID, and adversarial element counts. Existing Rust parsers decode elements but do not report these conditions as typed, bounded findings without heap allocation.

## Non-goals

- Parsing the 802.11 MAC header, fixed fields, radiotap, or full frames (callers pass the IE region only).
- Semantic interpretation of RSN / WPA (see `embedded-sec-wifi-security-profile`), HT/VHT/HE capability decoding, rate decoding, country triplet decoding.
- Frame construction / encoding / injection. Receive-only analysis of supplied bytes.
- DMG (60 GHz), S1G, and mesh-specific mandatory-element rules.

## Evidence of gap

Checked 2026-12-19 (crates.io API search `ieee80211`, `libwifi`, `radiotap`, `802.11`, `wifi rsn`, `information element wifi`, `wifi beacon`; GitHub source inspection). Negative search results are not proof of absence.

| Crate | Version | URL | License | no_std | What it does | What is missing |
|---|---|---|---|---|---|---|
| ieee80211 | 0.5.9 | https://crates.io/crates/ieee80211, https://github.com/Frostie314159/ieee80211-rs | MIT OR Apache-2.0 | yes (`#![no_std]` in src/lib.rs) | Typed frame and element parsing/serialization; `ReadElements` element iteration with extension-ID support | No structural validation findings (duplicates, ordering, length contradictions, budget); edition 2024 / rust-version 1.87 (above this repo's 1.81 floor); default features pull `crypto` + `defmt`; depends on scroll, bitfield-struct, num, tlv-rs and others |
| libwifi | 0.5.0 | https://crates.io/crates/libwifi, https://github.com/nukesor/libwifi | MIT OR Apache-2.0 | no (std; `Vec` fields in `StationInfo`, deps rand/log/thiserror/nom) | Frame parsing into owned structs | Heap-based, std-only, no validation findings |
| radiochron | 0.6.0 | https://crates.io/crates/radiochron, https://github.com/sergii-ziborov/radiochron | MIT OR Apache-2.0 | `no_std + alloc` under `embedded` feature | IE summary (`parse_information_elements`) for diagnostics | Requires `alloc` (`Vec`, `String`, `format!`); silently stops on truncation without a typed finding; no duplicate/order/length/channel checks; serde/serde_json mandatory deps |
| packet-dissector-ieee80211 | 0.6.3 | https://crates.io/crates/packet-dissector-ieee80211 | MIT OR Apache-2.0 | not verified (field-tree dissector framework) | Wireshark-like dissection of MAC frames and elements | Dissection tree, not policy/validation findings |
| radiotap | 1.3.0 | https://crates.io/crates/radiotap | MIT OR Apache-2.0 | not relevant | Radiotap header parsing | Does not touch IEs |

Decision: CREATE a small dependency-free validation layer. An optional `ieee80211` bridge feature was considered and rejected for 0.1.0 because `ieee80211` 0.5.9 declares `rust-version = "1.87.0"` and `edition = "2024"`, which would break this package's 1.81 MSRV for any user enabling the feature. Callers that already use `ieee80211` can pass the same IE byte slice to this crate.

## Public API (sketch)

```rust,ignore
pub struct Elements<'a>;                 // lazy bounded iterator
impl<'a> Elements<'a> {
    pub const fn new(ies: &'a [u8]) -> Self;            // default limit
    pub const fn with_limit(ies: &'a [u8], max: u16) -> Self;
    pub const fn offset(&self) -> usize;
}
impl<'a> Iterator for Elements<'a> { type Item = Result<Element<'a>, Error>; } // fused after first Err

pub struct Element<'a> { /* offset, raw id, body */ }
impl<'a> Element<'a> {
    pub fn id(&self) -> ElementId; pub fn raw_id(&self) -> u8; pub fn offset(&self) -> usize;
    pub fn body(&self) -> &'a [u8];          // bytes after the length octet
    pub fn ext_id(&self) -> Option<ExtElementId>;
    pub fn ext_body(&self) -> Option<&'a [u8]>; // bytes after the extension ID
    pub fn vendor_oui(&self) -> Option<Oui>; pub fn vendor_type(&self) -> Option<u8>;
}

#[non_exhaustive] pub enum ElementId { Ssid, SupportedRates, ..., VendorSpecific, Extension, Unknown(u8) }
#[non_exhaustive] pub enum ExtElementId { OweDhParameter, HeCapabilities, HeOperation, Unknown(u8) }

#[non_exhaustive] pub struct ValidationConfig { pub max_elements: u16, pub ds_channel_min: u8, pub ds_channel_max: u8,
    pub check_order: bool, pub report_hidden_ssid: bool, pub require_ssid: bool, pub require_supported_rates: bool }

pub fn validate_with<F: FnMut(Finding)>(ies: &[u8], config: &ValidationConfig, sink: F) -> Summary;
pub fn validate<const N: usize>(ies: &[u8], config: &ValidationConfig) -> Report<N>;
```

## Input/output formats

Input: the IE region bytes, a sequence of `[Element ID (1)][Length (1)][Information (Length)]` (IEEE 802.11-2020 clause 9.4.2.1). For Element ID 255 the first information octet is the Element ID Extension. Output: borrowed `Element` views, typed `Finding`s (kind, severity, optional byte offset) and a `Summary` of counts.

## Invariants

- Iterator never reads beyond the input; every slice uses `get`/checked arithmetic.
- Iterator yields at most `max_elements` elements, then one `Err(ElementLimit)` and stops.
- After any `Err` the iterator is fused (`None` forever).
- Validation emits each finding at most once per element occurrence; `MissingMandatoryElement` only when the walk completed.
- No allocation; no recursion; work O(len(ies)).

## Resource limits

- Default `max_elements` 256 (a 2304-octet frame body holds at most 1152 empty elements).
- Validation state: two 256-bit sets (64 bytes) plus a few counters; `Report<N>` stores `N` findings (`size_of::<Finding>()` estimated 24 bytes on 32-bit targets) — estimate, not measured.

## Error model

`Error` (`#[non_exhaustive]`, Copy): `TruncatedHeader { offset, id }`, `TruncatedBody { offset, id, declared, available }`, `ElementLimit { limit }`. Validation converts these into findings; it never fails.

## Dependencies / features

None. Features: `alloc` (reserved, no effect), `std` (implies `alloc`; enables `std` for tests). Dev: `proptest`.

## Licensing rationale

Independently authored from IEEE 802.11-2020 (clause 9.4.2 element format and element ID table; clause 9.3.3 Beacon / Probe Response frame body order) — cited and paraphrased, no text copied. No GPL sources consulted. MIT OR Apache-2.0.

## Threat model

Input is adversarial (spoofed beacons). Risks: panics/out-of-bounds (mitigated by checked access), unbounded work (element budget), misleading findings (findings describe structure only), identifier leakage (`Element` Debug redacts body bytes; findings never contain SSID bytes).

## Synthetic examples

`00 04 74 65 73 74  01 02 82 84  03 01 06` → SSID "test", Supported Rates, DSSS channel 6; no findings.
`00 21 <33 bytes>` → `SsidTooLong { len: 33 }`.
`03 01 0f` → `InvalidDsChannel { channel: 15 }`.
`30 02 01 00 30 02 01 00` → `DuplicateElement { id: Rsn }`.
`dd 05 00 50` → `TruncatedElement { declared: 5, available: 2 }`.

## Acceptance cases

Empty input; one trailing byte; length exceeding remaining; exactly-fitting element; 32/33-byte SSID; channel 0/1/14/15; duplicate singleton; duplicate non-singleton vendor elements (no finding); out-of-order DSSS before SSID; extension element with length 0; unknown IDs counted, not rejected; element budget `max`, `max+1`; report capacity overflow counted in `dropped`.

## Validation status

NOT_RUN.
