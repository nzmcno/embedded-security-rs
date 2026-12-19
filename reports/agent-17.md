# Report agent-17

Capabilities: `ir-timing-analysis`, `serial-records` (both P1). Phase: authoring only —
nothing was compiled, run or tested. Validation: NOT_RUN.

## Research summary (2026-12-19)

- IR: `infrared` 0.14.2 (MIT OR Apache-2.0, no_std) decodes NEC/RC-5/RC-6/SBP/Denon but has no
  SIRC, no statistics/clustering/glitch/frame diagnostics, no confidence or rejection reasons,
  and its `Capture` decoder's `spans()` is `todo!()`; `master` moved to edition 2024. `irp` is
  host-only; `ir-remote` is transmit-oriented with a non-standard license; `infrared-rs` is GPL.
  → CREATE. Timing facts from SB-Projects NEC/RC-5/SIRC pages (cited in spec and module docs).
- Serial: `cobs` 0.4.0 (MIT OR Apache-2.0, no_std with default-features off) has a byte-wise
  streaming `DecoderState::feed` → WRAP behind feature `cobs`; 0.5.x needs Rust ≥ 1.86 (pinned
  to 0.4). `corncobs` is MPL-2.0 (not used). `serial-line-ip` requires a leading END, errors on
  partial headers and lacks resync/counters; `slip-codec` is std-only → SLIP CREATE from RFC 1055.
  No no_std line framer with overflow policy/redaction/diagnostics found → CREATE.

## Static self-review findings (fixed)

1. `identify`: `nec.ok()` moved the result that `error_of(&nec)` later borrowed → use
   `as_ref().ok().copied()`.
2. `identify`: closure binding `frame` shadowed the function parameter → renamed `nec_frame`.
3. `cluster()`: const generic declared before the type parameter → reordered to
   `<I, const N: usize>` for clarity with older-compiler expectations.
4. RC-5 test: `[H, 3H]` would hit the trailing-space rule, not `TimingMismatch` → added a final
   mark so the long space is interior.
5. Stats test comment contained a stray arithmetic note → replaced with the derivation.
6. `Clusters` RAM estimate corrected (a `Cluster` is ~24 bytes with padding) in docs/README/spec.
7. Redaction test: array-repeat of `b"a"` relied on an uncertain coercion → explicit `&[u8]`.
8. COBS test: identity `map` removed.
9. Serial example: `LineFramer::<'_, 128>` turbofish → `LineFramer::<128>`.
10. Fuzz harness: `if` branches of `&[u8; 0]` / `&[u8; 2]` → explicit slices.
11. Framer/decoders: avoided the NLL "conditional return of a borrow" pattern — events that
    borrow the buffer are only constructed on the return path (`finish`, `emit_frame`), while
    branching decisions use non-borrowing values.

## Reviewed, believed correct (not verified by a compiler)

- MSRV 1.81 constructs only: let-else, `is_some_and`, `abs_diff`, `#[default]` enum variant,
  `core::error::Error`, const fns with struct update. No let-chains, no `is_none_or`.
- No `unwrap`/`expect`/slice indexing in library code paths; all buffer access via
  `get`/`get_mut`; counters saturating; loops bounded by input length or protocol maxima.
- Redacting `Debug` for `Record`, `Frame`, `LineFramer`, `SlipDecoder`, `CobsDecoder`, `Redaction`.

## Unresolved issues / assumptions

- `cobs` 0.4.0 declares no `rust-version`; building it (and `thiserror` 2 no_std, which needs
  `core::error::Error`, Rust 1.81) at MSRV is assumed, not verified.
- NEC nominal unit rounded to 563 µs (562.5 µs); SB-Projects quotes 560 µs. Default tolerance
  (±25 %, 60 µs floor), glitch threshold (100 µs) and frame gap (10 ms) are reasoned defaults,
  not measured.
- `Confidence` is a documented ranking heuristic, not a probability.
- Redaction with `OverflowPolicy::Split` cannot detect a pattern straddling a split boundary
  (documented; `Truncate` recommended for reliable masking).
- Baud-mismatch signal is a heuristic over 0x00/0xFF ratios; thresholds need hardware calibration.
- License files of `cobs`/`thiserror`/`proptest`/`libfuzzer-sys` not inspected file-by-file
  (crates.io/Cargo.toml metadata only).
