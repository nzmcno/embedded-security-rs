# Report agent-27 — ble-pairing-audit

Date: 2026-12-19. Phase: authoring only. Nothing was compiled, run or tested. No git operations. (Local helper use: `curl` for crates.io metadata and the public Bluetooth Core v5.4 HTML pages, Python only to strip HTML in the session scratchpad and for one test-file text edit; no project code, tests, examples or scripts were executed.)

## Decision

| Capability | Decision | Output |
|---|---|---|
| ble-pairing-audit (P2) | CREATE | `crates/embedded-sec-ble-pairing-audit/`, `specifications/ble-pairing-audit.md`, `tasks/ble-pairing-audit.md` |

## Research evidence (2026-12-19)

- crates.io queries: `smp`, `security manager`, `ble pairing`, `bluetooth smp`, `trouble-host`, `bt-hci`, `bleps`, `nrf-softdevice`. Negative results are not proof of absence.
- `trouble-host` 0.8.0 (Apache-2.0 OR MIT, no_std): `mod security_manager` is private behind feature `security`; only `BondInformation`, `IdentityResolvingKey`, `LongTermKey`, `OobData`, `PairingFailedReason` re-exported (https://github.com/embassy-rs/trouble/blob/main/host/src/lib.rs).
- `bluetooth-host` 0.2.0 (MIT, MSRV 1.89, tokio/serde_json/getrandom): `smp::method(init, resp, sc)` maps Table 2.8 only; no PDU parser API or findings.
- `bt-hci` 0.11.0 HCI only (MSRV 1.87); `nrf-softdevice` 0.1.0 vendor stack wrapper; `ble-doctor` 0.3.3 CLI; `alice-ble` 1.0.1 stack (no_std unverified); `burble` 0.2.2 MPL-2.0; `bleps` not on crates.io.
- Specification: Core v5.4 Vol 3 Part H and Part C HTML from bluetooth.com; tables 2.6/2.7/2.8, 3.3–3.8, §2.3.1, §2.3.4, §2.3.5.1, §2.4.2.4, §2.4.6, §3.6.1, §3.6.7, Part C §10.2.1 read and paraphrased (no verbatim copying beyond identifiers). Figure 3.3 (AuthReq bit positions) and Figure 3.11 (key distribution bits) are images in the HTML; bit positions are taken from the well-known layout and the field order in the text (see open issues).

## Design highlights

- `parse_pdu` is exact-length; typed metadata for 0x01/0x02/0x05/0x0B/0x0E only. 0x03, 0x04, 0x06–0x0A, 0x0C, 0x0D → `SmpPdu::Withheld { command, len }`; reserved codes → `SmpPdu::Reserved { code, len }`. No accessor or field for withheld data; tested by exhaustive destructuring, Debug content and a `size_of::<SmpPdu>() <= 16` bound.
- `PairingSession` (directional) → `PairingSummary`: method, association model (Tables 2.6–2.8), key authentication, effective key size, bonding, MITM requested/achieved, CTKD (+h7), negotiated vs observed key kinds, failure (+sender), Security Request ignored/unmet, anomalies.
- `assess` with `Policy { minimum_level (default L4), minimum_key_size (16), allow_just_works (false), require_bonding (false), assume_oob_authenticated (false) }` → 21 stable codes (`SMP-*`).

## Static self-review (reading only)

Checked every file in the package against: `#![no_std]`/`#![forbid(unsafe_code)]`/`#![warn(missing_docs)]`; doc comments on all public items; no `unwrap`/`expect`/input-derived indexing in library code (`from_payload` indexes a `&[u8; 6]` with constants; PDU slices use `split_first`/`first_chunk`/`first`); saturating counters; MSRV-1.81 APIs only (`first_chunk` 1.77, let-else, `Option::is_some_and` 1.70, `core::error::Error` 1.81; no `is_none_or`, no let-chains); exhaustive matches (Table 2.8 match re-derived row by row: 16 non-NINO/non-reserved pairs covered); derive requirements (all Hash/Eq members derive them; `Findings<N>` uses a `Copy` placeholder array); imports used; README/example/tests names match the API.

Fixes made during review:
1. Renamed a misleading test variable (`io_oob` → `i_oob`) in the Table 2.6 test.
2. Added explicit `[(u8, _); N]` annotations in two integration-test arrays to avoid integer inference ambiguity.
3. Hand re-derived every expected value in unit/integration tests (finding order and counts in `legacy_just_works`, `legacy_passkey_entry_level3`, `capacity_one_keeps_first_and_counts_rest`, the lib.rs doctest; Table 2.6/2.7 16-cell grids; level table for key sizes 6/7/15/16/17).

## Unresolved issues / assumptions

- Nothing compiled. Highest-risk constructs: coercion of `&[u8; N]` to `&[u8]` inside tuple array literals passed to `run(&[...])` in `tests/public_api.rs` (relies on expected-type propagation through `&[...]` and tuples); `use super::*` picking up parent-module private `use` imports in unit tests; `self as u16` on a `#[non_exhaustive]` enum with explicit discriminants in a `const fn`.
- AuthReq/Key Distribution bit positions come from figures not present as text in the HTML; values match field order and widely published layout but were not read from the figure itself.
- Interpretations (documented in docs/design.md): bonding requires both sides' Bonding_Flags = Bonding; CTKD requires LinkKey in both *response* key fields; Security Request "met" checks Bonding, MITM and SC; a one-sided invalid key size (e.g. 17 vs 16) still yields a level from the effective size, with `SMP-KEY-SIZE-INVALID` reported separately.
- "Negotiated" does not prove link encryption; Security Request "ignored" may be LL re-encryption with existing keys.
- Core v6.0 Part H was not diffed against v5.4.
- `libfuzzer-sys` license at exact version UNVERIFIED (fuzz-only package).
