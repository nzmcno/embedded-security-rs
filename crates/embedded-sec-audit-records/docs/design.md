# Design

## Problem

Bounded, exportable, optionally tamper-evident audit trail for authorized assessment devices.
See `../../specifications/audit-records.md`.

## Non-goals

Persistence, clocks, authentication (no keys), log shipping, custom crypto.

## Evidence of gap (links, date checked)

2026-12-19: https://crates.io/crates/factlog (0.7.0; tokio/serde_json/object_store deps, MSRV 1.89),
https://crates.io/crates/pamoja-audit (0.2.1; framework deps, MSRV 1.89),
https://crates.io/crates/crtx-ledger (0.9.0; AGPL-3.0-or-later). Negative search is not proof of absence.

## Public API

`Record` builder, `Ident`, `Field`/`FieldKey`/`FieldValue`/`ShortText`, `EventKind` (newtype with
constants), `Outcome`, `Sensitivity`; `RecordLog<N>` (`new`, `resume`, `append`, `iter`, `get`,
`oldest`, `newest`, `dropped`, `next_seq`, `chain_anchor`, `last_hash`, `clear`); `binary`
(`encode`, `encode_all`, `encoded_len`, `decode`, `frames`, `FORMAT_VERSION`, `MAX_BODY_LEN`,
`MAX_FRAME_LEN`); `json` (`write_record`, `write_json_lines`, `write_json_string`, `ExportPolicy`,
`SliceWriter`, `REDACTED`); `chain` (`chain_hash`, `verify_chain`, `ChainError`, `GENESIS`).

Design choices:

- `EventKind` is a `u16` newtype, not an enum with `Other(u16)`, so each code has exactly one
  representation and the encoding stays canonical.
- `Outcome`/`Sensitivity` unknown codes are decode errors: this crate owns the format and v1 defines
  the full set (fail closed); a new value requires a new format version.
- `append` performs every fallible step (sequence overflow, hashing) before mutating the ring.
- Sequence numbers are only consumed by stored records (rejected records leave no gap); overwritten
  records leave a visible gap at the start that `dropped` explains.
- `clear` keeps `next_seq` and moves the anchor to the last hash so exported batches chain together.
- `resume(next_seq, last_hash)` continues a chain after reboot when the caller persisted both values.

## Input/output formats

### Binary format v1

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | `body_len` u16 LE |
| 2 | 1 | version = 1 |
| 3 | 1 | flags: bit0 actor, bit1 subject, bit2 hash, bits 3..7 zero |
| 4 | 8 | seq u64 LE |
| 12 | 8 | timestamp u64 LE |
| 20 | 2 | kind u16 LE |
| 22 | 1 | outcome 0..=4 |
| .. | 2+n | actor: sensitivity (0..=2), len (1..=32), UTF-8 |
| .. | 2+n | subject: same |
| .. | 1 | field_count 0..=4 |
| .. | var | field: key_len (1..=16), key `[a-z][a-z0-9_.-]*`, sensitivity, tag, value (0 u64 LE / 1 i64 LE / 2 bool 0|1 / 3 len 0..=32 + UTF-8) |
| .. | 32 | chain hash |

### Canonical body for hashing

Body bytes with the hash flag cleared and without the 32 hash bytes.

### JSON Lines

See `src/json.rs`; redacted values are the string `[redacted]`.

## Invariants

Monotonic +1 sequence numbers; at most N records; oldest→newest iteration; strict canonical decoding
(`encode(decode(x)) == x`); unique field keys.

## Resource limits (estimates)

`Record` ~330 B, ring ~N×336+100 B, hashing stack ~450 B. Decoder work bounded by 332-byte frames
and ≤ 4 fields.

## Error model

`Error`, `EncodeError`, `DecodeError`, `chain::ChainError` — all `Copy`, `Display`, `core::error::Error`.
`chain::ChainError` (struct) and `chain::ChainErrorKind` are `#[non_exhaustive]`
(the struct since followup-03); callers read `index` and `kind` but cannot
construct a `ChainError` outside the crate.

## Dependencies and features

Default: none. `hash-chain`: `sha2 = "0.10"` (repository MSRV rule; API verified against local 0.10.9). `serde`: derives on
plain enums only.

## Threat model

Adversarial stored bytes → strict decoder, no panics, fuzz target. Accidental corruption / naive edits →
hash chain. Malicious editor with write access → **not** covered (needs a key; future `keyed-chain` with
HMAC via `hmac` 0.12 (`Mac` trait, `Hmac::<Sha256>::new_from_slice`) once its API is verified against
its source; `hmac` 0.13 is excluded by the MSRV rule).
Privacy → JSON redaction by sensitivity, redacting `Debug`; binary export carries everything.

## Open questions

- Add `keyed-chain` with `hmac` 0.12 after verifying its API (not in the local registry during authoring).
- Should the ring expose "export since sequence N" for incremental shipping?
