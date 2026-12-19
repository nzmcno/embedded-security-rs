# reviewer-16 — independent static review (wave 6)

Date: 2026-12-19. Method: reading only. No cargo, rustc, rustfmt, tests, examples or scripts
were run; no state-changing git commands. Every "compiles" judgement is an **estimate**, not a
compilation result.

Assigned crates: `embedded-sec-ir-timing-analysis`, `embedded-sec-serial-records`.

## embedded-sec-ir-timing-analysis

Read: `Cargo.toml`, `src/{lib,error,pulse,tolerance,fit,stats,cluster,frames,analysis}.rs`,
`src/protocol/{mod,nec,rc5,sirc}.rs`, `tests/{protocols,analysis,properties}.rs`,
`tests/common/mod.rs`, `examples/analyze_capture.rs`, `fuzz/Cargo.toml`,
`fuzz/fuzz_targets/analyze_train.rs`, README, `docs/{design,validation}.md`,
`THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`.

Definite errors fixed: **0**.

Spec check (SB-Projects pages fetched 2026-12-19):
- NEC: 9 ms / 4.5 ms leader, 2.25 ms repeat space, 560 µs burst, 0 = 1.125 ms, 1 = 2.25 ms,
  LSB first, address / ~address / command / ~command, extended 16-bit address keeps the command
  inverse. Crate nominal 563 / 1688 µs (562.5 µs unit rounded) is documented and within
  tolerance; `NecFrame::from_raw` uses `to_le_bytes` so byte 0 = first byte on air. OK.
- RC-5: 889 µs half bit (1.778 ms bit), 14 bits MSB first: S1, S2, toggle, 5 address, 6 command;
  0 = burst in first half (`(Mark, Space) => 0`); RC-5X command bit 6 = !S2. OK.
- SIRC: 2.4 ms start + 0.6 ms space, 1.2 / 0.6 ms marks, 0.6 ms spaces, LSB first, 7 command
  then 5 / 8 / 5+8 bits. OK.
- Example values confirmed on the pages: NEC $59/$16, RC-5 $05/$35, SIRC address 1 / command 19.
- No transmit/encode/replay API: the public library only exposes views, statistics,
  clustering, segmentation, decoders and identification. `nec_layout` / `rc5_layout` /
  `sirc_layout` live only in `tests/common/mod.rs` (test fixtures).

Compile checks (all consistent): module/function namespace sharing (`frames`, `cluster`);
array-based derives on `Clusters<N>` / `TrainAnalysis<C>`; `Deglitch: Clone` for `identify`;
const fns; let-else / `is_some_and` / `abs_diff` at 1.81; wildcard arms for
`#[non_exhaustive]` enums in integration tests and the example; `use super::*` picks up parent
imports in unit tests.

Hand recomputation: fixture literals vs layout functions (NEC 67, RC-5 19, SIRC 25 entries,
bit-by-bit); NEC max deviation 5 permille; +20 % stretch mean 195 permille -> confidence 62
(asserted 56..=62); unit estimates 600 / 833 (errors 200, 199 permille) / 889 / NEC capture
79790 / 142 = 561 (asserted 555..=565, max error 42 permille -> consistent); stats total 17430,
mark mean 2670; error indices 11 and 68; cluster counts 5 / 3 / 4 / 6.

Open (non-blocking):
- `src/pulse.rs`, `src/frames.rs`, `src/cluster.rs`, `src/tolerance.rs`: `Pulse`, `Frame`,
  `Cluster`, `Tolerance`, `Level` are not `#[non_exhaustive]` (plain value types; design choice).
- `src/protocol/rc5.rs:78`: any final space is taken as the trailing gap (harmless).

Compile confidence (estimate): **high**.

## embedded-sec-serial-records

Read: `Cargo.toml`, `src/{lib,error,frame,line,redact,diag,slip,cobs_stream}.rs`,
`tests/{line_framing,frame_decoders,properties}.rs`, `examples/uart_log.rs`,
`fuzz/Cargo.toml`, `fuzz/fuzz_targets/{line_framer,frame_decoders}.rs`, README,
`docs/{design,validation}.md`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`.

Definite errors fixed: **0**.

`cobs` 0.4.0 WRAP (docs.rs `src/dec.rs`, `src/lib.rs`, `Cargo.toml.orig`, crates.io versions API,
fetched 2026-12-19):
- `DecoderState::{Idle, Grab(u8), GrabChain(u8)}`, `pub fn feed(&mut self, data: u8) ->
  Result<DecodeResult, DecodeError>`; `DecodeResult::{NoData, DataStart, DataComplete,
  DataContinue(u8)}` — matches `src/cobs_stream.rs:85-111` exactly. Neither enum is
  `#[non_exhaustive]`; both derive only `Debug` (the wrapper only pattern-matches, so fine).
- State machine: Idle+0 -> NoData; Idle+n -> DataStart; Grab(0)+n -> DataContinue(0);
  GrabChain(0)+n -> NoData; Grab/GrabChain(0)+0 -> DataComplete; 0 mid-run -> `InvalidFrame`
  and reset to Idle. The wrapper's "error already resynchronised" comment is correct.
- `#![no_std]` unconditionally; features `default = ["std"]`, `std = ["alloc", "thiserror/std"]`;
  `thiserror = { version = "2", default-features = false }`. So `default-features = false` is
  no_std. Only 0.4.0 exists in the 0.4 line; 0.5.x declares 1.86/1.87 (correctly avoided).
- THIRD_PARTY_NOTICES lists `cobs` and transitive `thiserror`.

RFC 1055 constants `src/slip.rs:17-23`: END 0xC0, ESC 0xDB, ESC_END 0xDC, ESC_ESC 0xDD. OK.

Hand recomputation: all COBS vectors (01 00; 01 01 00; 03 11 22 02 33 00; 02 11 01 01 01 00;
FF + 254 bytes; invalid 05 11 00; overflow discarded 1; unsynced 2 / empty 1), SLIP vectors,
line framer (delimiters, CRLF across chunks, AnyNewline empty record, truncate/split at
N-1/N/N+1, poll contract used = 2, flush timestamps 5..9, redaction across split
"password=***" / "***** ok"), diagnostics 166 / 900 / 750 permille, 168 discarded, traffic
monitor (idle 2, longest 1200, window 42; integration: idle 1, 1900, 4), truncation leaves
"user=admin passw".

Open (non-blocking):
- `thiserror` 2 no_std relies on `core::error::Error` (1.81) — matches MSRV; confirm at
  validation time.

Compile confidence (estimate): **high**.
