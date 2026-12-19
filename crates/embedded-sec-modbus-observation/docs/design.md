# Design

## Problem

Defenders monitoring authorized Modbus segments need to know whether observed traffic is well
formed and stays within a read-only envelope. Existing crates are client/server stacks or
codecs, not passive policy evaluators (see `../../../specifications/modbus-observation.md`).

## Non-goals

No transmission, replay or modification of frames. No serial/TCP I/O, no RTU silence timing,
no TCP reassembly. No Modbus ASCII or Modbus/TCP Security. No interpretation of register maps.

## Evidence of gap (links, date checked)

2026-12-19: `mbus-core` 0.16.0 (GPL-3.0/commercial, https://github.com/Raghava-Ch/modbus-rs),
`modbus-core` 0.2.0 (MIT/Apache, no_std, MSRV 1.85, rejects unknown function codes,
https://github.com/slowtec/modbus-core), `rmodbus` 0.13.0 (Apache-2.0, server framework,
https://github.com/alttch/rmodbus), `tokio-modbus` 0.17.0 (std/Tokio), `modbus-rtu` 1.3.1
(std master). Negative search results are not proof that nothing else exists.

## Public API

- Parsing: `parse_tcp_adu(&[u8]) -> Result<(TcpAdu, &[u8]), Error>`,
  `parse_rtu_adu(&[u8]) -> Result<RtuAdu, Error>`, `Pdu::parse`, `crc16_modbus`.
- Classification: `FunctionCode`, `FunctionCategory`, `ExceptionCode` (with `Unknown(u8)` /
  `UserDefined(u8)` variants).
- Validation: `validate_request`, `validate_response` -> `Result<(), FieldIssue>`,
  `diagnostics_sub_function`.
- Policy: `FunctionSet` (128-bit mask), `ObservationPolicy` (`read_only()` default),
  `Direction`.
- Evaluation: `Observer<UNITS, PENDING>` with `observe_tcp`, `observe_tcp_adu`, `observe_rtu`,
  `observe_rtu_adu` returning `Findings`; `stats()`, `pending_len()`, `clear_state()`.

## Input/output formats

See the specification for byte layouts. Output is `Findings` (up to 8 `Finding` values in
detection order) and cumulative `Stats`.

Evaluation order per frame:
1. Expire pending requests older than `response_timeout_us` (`RequestsTimedOut`).
2. Reject function code 0, and exception-bit function codes in requests (`Malformed`).
3. RTU reserved address 248..=255 (`ReservedAddress`).
4. Request: field validation (`InvalidRequest`), policy (`FunctionNotPermitted`), broadcast
   write (`BroadcastWrite`), state-changing FC 8 sub-function, then insert into the pairing
   table (`DuplicateTransaction` / `PairingTableFull`). RTU broadcasts are not inserted.
5. Response: take the pending entry for (transaction id, unit), validate the response against
   the request's expected shape (`InvalidResponse`), then `UnmatchedResponse` /
   `ResponseFunctionMismatch`, then exception handling (`ExceptionResponse`, `ExceptionStorm`).

## Invariants

- No panics on input. Only checked splitting is used, and indices are compile-time constants into
  fixed arrays.
- Counters saturate. A clock that runs backwards never expires state.
- Tables never grow: `PENDING` pairing slots (oldest evicted), `UNITS` exception windows
  (overflow counted).
- Findings never contain register or coil payload values. Borrowed views (`Pdu`) and the
  internal echo store have manual `Debug` impls that print lengths only.

## Resource limits (estimates)

`Observer<U, P>` is about `24·P + 24·U + 72` bytes. `Findings` is about 112 bytes. No heap. Each
frame costs O(P + U + n).

## Error model

`Error` covers structural failures (truncation, oversize, protocol id, MBAP length, CRC,
trailing bytes, invalid function code). `FieldIssue` covers field-level violations and is
carried inside findings. Neither type carries strings. Both implement `Display` and
`core::error::Error`.

## Dependencies and features

No dependencies. `alloc`/`std` features are reserved. Dev: `proptest`. Fuzz: `libfuzzer-sys`.
No dependency on other packages in this repository.

## Threat model

Inputs are adversarial. Flooding requests evicts pending entries, which is reported. Flooding
exceptions from many unit ids exhausts the per-unit table, which is counted in
`Stats::untracked_units`. Findings per frame are bounded. A wrong direction supplied by the
caller is the main source of false findings. TCP unit id 0 is treated like a broadcast for write
findings as a heuristic, because gateways may forward it as a serial broadcast.

## Open questions

- Should the observer track per-unit function-code inventories (first-seen findings)?
- Optional `modbus-core` bridge once the repository MSRV floor reaches 1.85.
- Modbus ASCII (LRC) support.
