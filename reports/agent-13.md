# Report agent-13

Capabilities: `modbus-observation`, `can-observation` (P1). Authoring only. Nothing was compiled
or executed. Validation: NOT_RUN.

## Research (2026-12-19)

| Candidate | Finding | Evidence |
|---|---|---|
| mbus-core 0.16.0 | no_std, but **GPL-3.0 or commercial** (repo `LICENSE`; crates.io `license-file`) | https://github.com/Raghava-Ch/modbus-rs, https://docs.rs/mbus-core |
| modbus-core 0.2.0 | no_std, MIT OR Apache-2.0, edition 2024, MSRV 1.85; `rtu::response_pdu_len` errors on unknown FCs | https://github.com/slowtec/modbus-core |
| rmodbus 0.13.0 | Apache-2.0, no_std without default features, server framework | https://github.com/alttch/rmodbus |
| tokio-modbus 0.17.0 | MIT/Apache, std + Tokio | https://github.com/slowtec/tokio-modbus |
| modbus-rtu 1.3.1 | MIT, std master (serialport/tokio); source not inspected | https://crates.io/crates/modbus-rtu |
| crc 3.4.0 / crc-catalog 2.5.0 | MIT/Apache; `CRC_16_MODBUS` check 0x4B37, residue 0; crc MSRV 1.83 | local registry source |
| embedded-can 0.4.1 | MIT/Apache, no_std, `Frame`/`Id`/`ErrorKind` API verified at tag `embedded-can-v0.4.1` | https://docs.rs/embedded-can/0.4.1 |

## Decisions

- modbus-observation: CREATE, zero dependencies. Lenient parser + policy/pairing observer.
- can-observation: CREATE, with optional REUSE of `embedded-can` 0.4 as an adapter.

## Static self-review findings (fixed during review)

1. `CanId` Display: `{:#X}` prints a lowercase `0x` prefix. Tests that expected `0X…` were corrected,
   and the odd `x` suffix for extended IDs was removed. Width now distinguishes the formats
   (3 vs 8 hex digits).
2. Modbus `Error` Display test asserted lowercase-first messages, but "RTU…"/"MBAP…" are
   uppercase acronyms. Changed to a non-empty / no trailing period check.
3. Modbus per-unit window lookup used `iter_mut().flatten().find()` followed by a second
   `iter_mut()` in the `None` arm (possible NLL conflict). Rewritten with index (`position`) +
   `get_mut` + `get_or_insert`.
4. CAN observer table lookup used an `if let … iter_mut().find()` / `else if let … iter_mut()`
   chain. Rewritten with precomputed `position`s and `get_mut` to avoid temporary-lifetime borrow
   issues.
5. `IdRule::with_period`/`with_dlc` used `mut self` field assignment in a `const fn`. Switched to
   struct-update syntax (`..self`).
6. `fnv1a32` was a `const fn` with index-based `while` loop. Changed to an iterator `fold`
   (no indexing).
7. `bus_load_permille` used a bare `self.policy.timing?;`. Replaced with an explicit check.
8. Example closure declared `let mut` without mutation (`unused_mut`). Fixed.
9. Integration test tuple array with untyped integer literals: added an explicit type.
10. RAM estimates in README/observer docs aligned (Modbus ≈ 24·P + 24·U + 72 B; CAN ≈ 96·N + 128 B).
11. A stray empty file was created at the repository root by mistake and deleted right away.

Checked without findings: imports and unused imports, MSRV-gated APIs (`split_at_checked`
1.80, `split_first_chunk`/`split_last_chunk`/`first_chunk` 1.77, `is_some_and` 1.70, `div_ceil`
1.73, `abs_diff` 1.60, `#[default]` 1.62, `core::error::Error` 1.81), no let-chains, no
`is_none_or`, `[None; N]` only with `Copy` element types, exhaustive matches (non_exhaustive
external `ErrorKind` has a wildcard), no `unwrap`/indexing on input-derived offsets in library
code, saturating counters, missing docs, README/API name consistency.

## Unresolved issues / assumptions

- Nothing was compiled. Remaining type or borrow errors are possible despite the review.
- Modbus Annex A reserved function codes are not named separately (they are reported as `Unknown`).
- The FC 8 state-changing sub-function list (0x01, 0x04, 0x0A, 0x14) and the FC 15 / FC 23 limits
  (1968, 121) come from my reading of V1.1b3 / Serial Line V1.02. Verify against the PDFs.
- TCP unit id 0 is treated as a broadcast for `BroadcastWrite`. This is a heuristic, because
  gateways differ.
- RTU response pairing assumes one outstanding request per address. The caller supplies the
  direction.
- RTU test frames use the crate's own CRC (validated only by the catalogue KAT 0x4B37 and the
  residue property). No external RTU frame vector was used.
- The CAN FD bit-length model is approximate: dynamic stuff bits are charged at the nominal rate
  and the transceiver delay is ignored. The classic formula follows Davis et al. 2007.
- Storm/burst thresholds, windows and response timeouts are crate defaults, not spec values.
- `libfuzzer-sys` and `nb` licenses were checked from crates.io metadata only.
