# embedded-sec-audit-records

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, structured audit records for authorized assessment devices: what the device
did, when (caller-supplied time), to what, and with which outcome. A fixed-capacity
`RecordLog<N>` keeps records in RAM with a monotonic sequence number, exports them as
JSON Lines (with sensitivity-based redaction) or as a compact, deterministic,
versioned binary format, and can optionally chain records with SHA-256 so that
accidental corruption or naive edits become detectable.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved, no effect yet |
| `std` | no | implies `alloc`; no effect yet |
| `hash-chain` | no | adds `sha2 = "0.10"` (default features off; API verified against 0.10.9) and the `chain` module; `append` fills chain hashes |
| `serde` | no | serde derives for `EventKind`, `Outcome`, `Sensitivity` only |

## Example

```rust,ignore
use embedded_sec_audit_records::{binary, json, EventKind, Field, FieldValue, FullPolicy,
    Ident, Outcome, Record, RecordLog, Sensitivity};

let mut log: RecordLog<32> = RecordLog::new(FullPolicy::OverwriteOldest);
log.append(Record::new(now_ms, EventKind::SCOPE_CHECK, Outcome::Denied)
    .with_actor(Ident::new("operator-1", Sensitivity::Internal)?)
    .with_subject(Ident::new("02:00:00:00:00:01", Sensitivity::Sensitive)?)
    .with_field(Field::new("reason", FieldValue::text("not_in_scope")?, Sensitivity::Public)?)?)?;

json::write_json_lines(&mut uart_writer, log.iter(), &json::ExportPolicy::default())?;
let n = binary::encode_all(log.iter(), &mut flash_page)?;
#[cfg(feature = "hash-chain")]
embedded_sec_audit_records::chain::verify_chain(log.iter(), &log.chain_anchor())?;
```

See `examples/audit_trail.rs`.

## Binary format v1 (summary)

Little-endian, one length-prefixed frame per record: `u16 body_len`, `u8 version (1)`,
`u8 flags` (actor, subject, hash; reserved bits must be zero), `u64 seq`, `u64 timestamp`,
`u16 kind`, `u8 outcome`, optional actor/subject (`u8 sensitivity`, `u8 len`, UTF-8),
`u8 field_count` (≤ 4), fields (`u8 key_len`, key, `u8 sensitivity`, `u8 tag`, value),
optional 32-byte chain hash. Maximum frame 332 bytes. Decoding is strict, so every record
has exactly one encoding. Full table: `src/binary.rs` and `docs/design.md`.

## Hash chain: what it does and does not do

`hash(n) = SHA-256(hash(n-1) || canonical_body(n))`. It detects corruption, reordering,
removal in the middle and naive edits. It is **not authentication**: anyone able to modify
the records can recompute the chain. Tail truncation is only detectable against an
externally stored last hash. A keyed variant (HMAC) is future work: the repository MSRV rule
requires `hmac` 0.12 (digest 0.10 era), which is not present in the local registry, so its API
could not be verified locally; `hmac` 0.13 (local) needs digest 0.11 and Rust 1.85+.

## Resource use (estimates, not measurements)

- `Record`: ~330 bytes (`Option<Record>` ~336). `RecordLog<N>`: ~`N * 336 + 100` bytes;
  `RecordLog<32>` ≈ 10.8 KiB.
- Hashing uses a 330-byte stack buffer plus the SHA-256 state (~110 bytes).
- JSON line: ≤ ~600 bytes per record.

## Limitations and unsupported cases

- No persistence layer; callers move encoded bytes to flash/UART themselves.
- Timestamps are not checked for monotonicity (clocks may be reset).
- The binary format carries **all** values, including `Sensitive` ones; protect stored bytes.
- At most 4 fields per record, keys ≤ 16 bytes, text ≤ 32 bytes, identifiers ≤ 32 bytes.
- JSON integers above 2^53 lose precision in JavaScript consumers.
- No keyed chain / signatures (future work).

## Reused crates vs. new code

Record model, ring, JSON and binary encodings are new code. SHA-256 is RustCrypto `sha2`
0.10.9 (optional). Existing hash-chained log crates found (`factlog`, `pamoja-audit`) are
host-oriented with heavier dependencies and newer MSRV; see `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
