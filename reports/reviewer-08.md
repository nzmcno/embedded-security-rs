# reviewer-08 — independent static review (2026-12-19)

Scope: `crates/embedded-sec-modbus-observation`, `crates/embedded-sec-can-observation`.
Method: I read every file. I did not run cargo, rustc, tests, examples or scripts, and I ran no
state-changing git commands. Confidence ratings are reviewer estimates, not compilation results.
Validation remains NOT_RUN.

## embedded-sec-modbus-observation

Files reviewed: `src/{lib,error,crc,pdu,rtu,tcp,function,policy,validate,finding,observer}.rs`,
`tests/{observe_tcp,observe_rtu,proptest_no_panic}.rs`, `examples/observe_tcp.rs`,
`fuzz/Cargo.toml`, `fuzz/fuzz_targets/modbus_frames.rs`, `Cargo.toml`, README, CHANGELOG,
THIRD_PARTY_NOTICES, `docs/{design,validation}.md`.

Protocol verification:
- CRC-16/MODBUS (`src/crc.rs:9-26`): reflected poly 0xA001, init 0xFFFF, no final XOR. Check
  value 0x4B37 and residue 0 are both tested. The CRC is low byte first on the wire
  (`src/rtu.rs:70` uses `from_le_bytes`; test builders use `to_le_bytes`). Correct.
- Quantity limits (`src/validate.rs:23-31`): 2000 / 125 / 1968 / 123 / 121, with FC23 read
  limited to 125. These match Application Protocol V1.1b3. Byte-count rules are ceil(qty/8) and
  2*qty. The address span check is `start + qty <= 0x10000`. Correct.

| Location | Issue | Status |
|---|---|---|
| `src/validate.rs:111` (after `Display for FieldIssue`) | `FieldIssue` is the `Err` type of public `validate_request` / `validate_response` but lacked `impl core::error::Error` (standards/api.md) | **Fixed**: impl added. CHANGELOG and `docs/design.md` updated |
| `src/validate.rs:36` | `STATE_CHANGING_DIAGNOSTICS` omits FC8 sub-function 0x0003 (Change ASCII Input Delimiter), which also changes configuration | Open (design decision) |
| README / `docs/design.md` | RAM estimates are unmeasured | Open (measure with `size_of` later) |

Compile checks performed with no problems found:
- Slice APIs against MSRV 1.81 (`split_first_chunk`, `split_last_chunk`, `first_chunk`,
  `split_at_checked`, `div_ceil`, `is_some_and`).
- Borrow patterns in `insert_pending` and `count_exception`.
- Const-fn repeat expressions and derive requirements (`Pending`/`ExpectedResponse` Copy/Debug).
- Integration tests use only the public API (field assignment on non-exhaustive
  `ObservationPolicy` is allowed).
- Example tuple/array coercion.

I recomputed every test expectation, including storm windows, eviction order, timeouts and byte
counts. All are consistent.

Definite errors fixed: 1 (standards). Confidence it would compile: **high** (estimate).

## embedded-sec-can-observation

Files reviewed: `src/{lib,error,id,frame,bus_error,timing,policy,stats,finding,observer,embedded_can_adapter}.rs`,
`tests/{observer,proptest_no_panic}.rs`, `examples/bus_stats.rs`, `Cargo.toml`, README,
CHANGELOG, THIRD_PARTY_NOTICES, `docs/{design,validation}.md`.

I checked the `embedded-can` 0.4.1 API with WebFetch against docs.rs (`trait.Frame.html`,
`src/embedded_can/lib.rs.html`, `src/embedded_can/id.rs.html`):
- `Frame: Sized` has seven required methods: `new(impl Into<Id>, &[u8]) -> Option<Self>`,
  `new_remote(impl Into<Id>, usize) -> Option<Self>`, `is_extended`, `is_remote_frame`,
  `id() -> Id`, `dlc() -> usize`, `data() -> &[u8]`. The mock in
  `src/embedded_can_adapter.rs:66-123` implements all of them with matching signatures.
- `StandardId::as_raw -> u16`, `ExtendedId::as_raw -> u32`, `From<StandardId|ExtendedId> for Id`,
  and `Id` is `Copy`. The adapter usage at lines 16-23 matches.
- `ErrorKind` is `#[non_exhaustive]` with Overrun/Bit/Stuff/Crc/Form/Acknowledge/Other. The
  wildcard arm at line 35 is present.
- No mismatches; no adapter edits needed.

| Location | Issue | Status |
|---|---|---|
| `Cargo.toml:24` | `embedded-can` 0.4.1 / `nb` 1.x `rust-version` not inspected locally | Open: verify `cargo +1.81 check --features embedded-can` |
| README | Size estimates unmeasured | Open |

Compile checks performed with no problems found:
- Const fns using `..self` and `[None; N]`.
- `if let … get_mut … else if let … get_mut` in `observe_frame` (NLL-accepted).
- `Default for CanObserver<'_, N>` via covariance.
- `prop_oneof!` with heterogeneous strategies (`FrameMeta: Debug` is satisfied).
- `dep:` feature syntax.
- `'_` in let type annotations.

I recomputed all hand-derived values (bit lengths 47/55, 111/135, 131/160, FD 30+549, 163+549,
62, 30+293; durations 270 000 / 334 500 ns; 9 966 µs mean; 270 ‰; tolerance boundaries; burst
windows; FNV-1a("a") = 0xE40C292C; `{:#05X}`/`{:#010X}` formatting). All correct.

Definite errors fixed: 0. Confidence it would compile: **high** (estimate), with and without
`embedded-can`.
