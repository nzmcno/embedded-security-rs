# Specification: embedded-sec-audit-records

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (spec written before code; updated after review) |
| Validation | NOT_RUN |
| Owner | agent-08 |

## Problem

An authorized assessment device must keep an auditable trail of what it did
(scope checks, operations started/completed, exports, configuration changes)
in bounded RAM, export it in a human/tooling friendly form (JSON Lines) and in a
compact deterministic binary form for storage or transfer, and optionally make
naive or accidental modification detectable.

## Non-goals

- No persistence/flash layer (see P2 `storage-records`); callers move encoded bytes.
- No clock: timestamps are caller supplied, units caller defined, not checked for monotonicity.
- The hash chain is **not** authentication: without a key anyone can recompute it.
  A keyed (HMAC) chain is future work (see below).
- No custom cryptography: SHA-256 comes from RustCrypto `sha2`.

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` (terms:
`audit log no_std`, `hash chain log`, `ring buffer log no_std`) and
`https://crates.io/api/v1/crates/<name>/<version>/dependencies`. Negative search
results are not proof of absence.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| factlog | 0.7.0 | https://crates.io/crates/factlog | Tamper-evident log with SHA-256 chains, Ed25519, Merkle proofs | Normal deps include `serde_json`, `tokio`, `getrandom`, `object_store`; crates.io `rust_version` 1.89; host oriented | MIT OR Apache-2.0 |
| pamoja-audit | 0.2.1 | https://crates.io/crates/pamoja-audit | Hash-chained signed audit entries | Depends on framework crates `pamoja-core`, `pamoja-security`; `rust_version` 1.89; no bounded ring | MIT |
| crtx-ledger | 0.9.0 | https://crates.io/crates/crtx-ledger | Append-only event log with hash chain | AGPL-3.0-or-later (copyleft, not usable here) | AGPL-3.0-or-later |
| quat_log | 0.2.0 | https://crates.io/crates/quat_log | no_std 2-bit state ring logger | Not structured records, no export | not checked |

Gap: no `no_std`, fixed-capacity structured audit record log with deterministic
binary encoding, JSON Lines export and an optional SHA-256 chain was found.

## Public API (sketch)

```rust,ignore
pub struct EventKind(u16);           // consts STARTUP, SHUTDOWN, CONFIG_CHANGE, SCOPE_CHECK, ...
pub enum Outcome { Success, Failure, Denied, Error, Info }
pub enum Sensitivity { Public, Internal, Sensitive }   // Ord
pub struct Ident;                    // 1..=32 bytes UTF-8 + Sensitivity
pub struct FieldKey;                 // 1..=16 bytes [a-z][a-z0-9_.-]*
pub enum FieldValue { U64(u64), I64(i64), Bool(bool), Text(ShortText) }
pub struct Field { key, value, sensitivity }
pub struct Record;                   // seq, timestamp, kind, outcome, actor, subject, <=4 fields, chain hash
impl Record { pub fn new(timestamp: u64, kind, outcome) -> Self; with_actor; with_subject; push_field }
pub enum FullPolicy { OverwriteOldest, RejectNew }
pub struct RecordLog<const N: usize>;
impl<const N: usize> RecordLog<N> {
    pub fn new(FullPolicy) -> Self; pub fn append(&mut self, Record) -> Result<u64, Error>;
    pub fn iter(&self) -> impl Iterator<Item = &Record>;   // oldest -> newest
    pub fn dropped(&self) -> u64; pub fn chain_anchor(&self) -> [u8; 32];
}
pub mod binary { encode, decode, Frames, MAX_FRAME_LEN, FORMAT_VERSION }
pub mod json { write_record, write_json_lines, ExportPolicy, SliceWriter }
#[cfg(feature = "hash-chain")] pub mod chain { verify_chain, chain_hash, ChainError }
```

## Input/output formats

### Binary format v1 (all integers little-endian)

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | `body_len` u16: bytes following this field |
| 2 | 1 | `version` = 0x01 |
| 3 | 1 | `flags`: bit0 actor, bit1 subject, bit2 chain hash; bits 3..7 MUST be 0 |
| 4 | 8 | `seq` u64 |
| 12 | 8 | `timestamp` u64 |
| 20 | 2 | `kind` u16 |
| 22 | 1 | `outcome` 0 Success, 1 Failure, 2 Denied, 3 Error, 4 Info |
| .. | 2+n | actor if bit0: sensitivity u8 (0 Public, 1 Internal, 2 Sensitive), len u8 (1..=32), UTF-8 bytes |
| .. | 2+n | subject if bit1: same layout |
| .. | 1 | `field_count` 0..=4 |
| .. | var | per field: key_len u8 (1..=16), key bytes, sensitivity u8, tag u8, value: tag 0 u64 (8), tag 1 i64 (8), tag 2 bool (1 byte, 0 or 1), tag 3 text (len u8 0..=32 + UTF-8) |
| .. | 32 | chain hash if bit2 |

Decoding is strict and canonical: unknown version, reserved bits, out-of-range
enumerations, bool not 0/1, invalid UTF-8, invalid key, duplicate keys, lengths over
limits, and `body_len` mismatches (truncation or trailing bytes) are errors.
Maximum frame: 2 + 330 = 332 bytes.

### Hash chain

`chain_hash(n) = SHA-256(chain_hash(n-1) || canonical_body(n))` where
`canonical_body` is the v1 body (from `version` to the last field) with flag bit2
cleared and no hash bytes; `chain_hash(-1)` is the anchor (32 zero bytes for a fresh
log, or the hash of the last evicted record after overwrite).

### JSON Lines

One RFC 8259 object per line terminated by `\n`:
`{"v":1,"seq":0,"ts":100,"kind":1,"kind_name":"startup","outcome":"success","actor":"op-1","fields":{"n":3},"chain":"<64 hex>"}`.
Values whose sensitivity exceeds `ExportPolicy::max_sensitivity` are written as the
string `"[redacted]"`. `u64` values above 2^53 may lose precision in JavaScript consumers.

## Invariants

- Sequence numbers are assigned by the log, strictly increasing by 1, never reused;
  on `u64` exhaustion append fails (`SequenceExhausted`).
- `iter` yields at most `N` records, oldest to newest.
- `dropped` counts overwritten or rejected records (saturating).
- `decode(encode(r)) == r` for every record `r`.
- Field keys are unique within a record.

## Resource limits

`size_of::<Record>()` estimated ~330 bytes; `RecordLog<N>` ≈ N × 336 + 64 bytes.
Hashing uses a 330-byte stack buffer. Estimates only.

## Error model

`Error` (build/append), `EncodeError::BufferTooSmall`, `DecodeError` (one variant
per strictness rule), `ChainError { index, kind }`. All `Copy`, `Display`,
`core::error::Error`, `#[non_exhaustive]`.

## Dependencies / features

| Feature | Effect |
|---|---|
| `alloc`, `std` | reserved |
| `hash-chain` | adds `sha2 = "0.10"` (default features off; transitively `digest` 0.10; API verified against local 0.10.9 / 0.10.7) and `chain` module; `append` fills chain hashes |
| `serde` | serde derives for plain enums |

`keyed-chain` (HMAC) is **not offered**: the repository MSRV rule (Rust 1.81) excludes
`hmac` 0.13 / `digest` 0.11 (Rust 1.85+), and `hmac` 0.12 is not in the local registry,
so its API could not be verified locally. Documented as future work.

## Licensing rationale

MIT OR Apache-2.0; sha2/digest are MIT OR Apache-2.0 (license files inspected locally).

## Threat model

Decoder input is adversarial (stored/transferred bytes): bounds-checked, no panics,
bounded loops (≤ 4 fields, frame ≤ 332 bytes). Integrity: the chain detects
accidental corruption and naive edits; an attacker with write access can recompute
it. Sensitive values never appear in JSON unless the policy allows; the binary
encoding carries full content (it is the storage format) — protect it accordingly.

## Synthetic examples

Actor `operator-1`, subject `02:00:00:00:00:01`, field `bytes_tx = 128`.

## Acceptance cases

Round trips (every value tag, with/without actor/subject/hash), truncation at every
offset, reserved flags, bad version, bool=2, invalid UTF-8, duplicate key, trailing
bytes, buffer too small; ring overwrite order, reject policy, N=0, N=1; chain verify
success, tamper detection, reorder detection, anchor after eviction; JSON escaping
and redaction; proptest decode-never-panics and round trip.

## Validation status

NOT_RUN.
