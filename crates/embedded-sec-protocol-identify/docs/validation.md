# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example classify
cd fuzz && cargo +nightly fuzz run identify -- -max_total_time=300
```

## Hardware validation plan

- Build for `xtensa-esp32s3-none-elf`; record code size and the stack
  high-water mark of `identify` with a 1500-byte payload.
- Replay the synthetic vectors from `tests/identify.rs` over UART/USB-serial
  and compare with host results.
- Optional later: measure false-positive rates on a licensed or synthetic
  corpus to calibrate confidences (no real captures in this repository).

## Authored tests

- `src/matchers.rs`: table order, bounded helpers, every matcher rejects empty
  and 1-byte input, TLS CCS/alert/length boundaries (18432 ok, 18433 rejected),
  HTTP status edge cases, MQTT remaining-length limits, QUIC CID limits.
- `src/identify.rs`: matcher-set operations, table coverage, unknown result.
- `src/types.rs`: bit/table order, confidence order, redacted `Input` Debug,
  distinct names.
- `tests/identify.rs`: one hand-built vector per protocol (with comments on
  why other matchers reject it), variants and negative mutations per protocol,
  wrong transport, ranking with a Low coincidence, port-only → Unknown, all
  zeros / all 0xFF (lengths 0..=300) / ASCII prose → Unknown, disabled
  matchers, port-hint consistency.
- `tests/properties.rs` (proptest): no panic, ranking order, evidence bounds,
  enabled-set respected, `identify`/`check` agreement, port hint does not
  change the candidate set.
- `fuzz/fuzz_targets/identify.rs`: no panic, ranking and evidence invariants.

## Static review (independent)

- Reviewer: reviewer-19. Date: 2026-12-19. Static reading only; nothing compiled or run. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, README, docs, THIRD_PARTY_NOTICES, CHANGELOG.
- Compile risks examined: `const HTTP_METHODS: [&[u8]; 9]` and `const LINES: [&[u8]; 2]` hold byte strings of different lengths; the annotated element type is the coercion target of every array element, so they compile as written. (An "explicit" rewrite with `&b"GET"[..]` would *not* compile in a `const`, because range indexing calls the non-const `Index` trait; `b"GET" as &[u8]` would.) Slice-vs-array comparisons (`p.get(4..8)? != [0xFE, b'S', b'M', b'B']`, `p.get(236..240)? != [99, 130, 83, 99]`, `neg.get(2..4) == Some(&[0x08, 0x00][..])`) resolve through `impl PartialEq<[A; N]> for &[B]` / `Option<T>: PartialEq`, inferring `u8`. `[Protocol; Self::COUNT]` in a non-generic impl, `static TABLE` of `fn` pointers (Sync), `(1 << Protocol::COUNT) - 1` as `u32`, `a & b != 0` precedence all fine.
- SMB2: NetBIOS session header 4 bytes (type `0x00`, 24-bit length ≥ 64), `FE 'S' 'M' 'B'` at 4..8, StructureSize 64 LE at absolute 8 (SMB2 offset 4), Command LE at absolute 16 (SMB2 offset 12), evidence end 18 — confirmed correct. STUN: top two bits of the type zero, length % 4, magic cookie `0x2112A442` at 4..8, ≥ 20 bytes — correct. TLS: content type 20..=23, record version `0x0300..=0x0304`, length 1..=18432 (2^14 + 2048), ClientHello type at 5, length at 6..9, legacy_version at 9..11 — correct.
- Every positive vector in `tests/identify.rs` re-run by hand through all 15 matchers: the uniqueness/ranking assertions hold (e.g. SSH banner without transport → SSH Certain + CoAP Low; DNS/Modbus/STUN rejections as commented). All-zero, all-0xFF and prose inputs rejected by every matcher at every length. `evidence.end <= payload.len()` holds for every matcher (each end offset is backed by a successful `get`).
- No input-reachable panic: all reads via `get`/`first_chunk`; arithmetic bounded or checked (DNS walk); `tpkt_len - 8` guarded by `tpkt_len >= 19`; fuzz `&rest[2..]` guarded by `first_chunk::<2>()`.
- Fixes: none needed (0 definite errors found).
- Open (non-blocking, design): record version `0x0304` (and `0x0300`) is accepted although RFC 8446 §5.1 fixes `legacy_record_version` at `0x0303`/`0x0301`; documented in README, left as is.
