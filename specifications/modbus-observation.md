# Specification: embedded-sec-modbus-observation

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-13 |

## Problem

Operators performing authorized assessments of industrial networks need to answer, from frames
they already captured or that a passive tap supplies: "is this Modbus traffic well formed, and
does it stay within a read-only envelope?" Existing Rust Modbus crates are client/server stacks
or codecs. They build and decode frames for a master or a slave, and most reject frames they
cannot answer. None evaluates observed traffic against a caller policy (permitted function
codes, broadcast writes, exception storms, request/response pairing) and reports typed findings.

## Non-goals

- Sending, replaying, injecting or modifying Modbus traffic. No client and no server.
- Serial or TCP I/O, RTU inter-frame silence detection (the caller delimits frames), TCP
  segment reassembly.
- Modbus ASCII and Modbus/TCP Security (TLS). Not supported in 0.1.0.
- Interpreting register contents or device-specific maps.

## Evidence of gap

Checked 2026-12-19 through the crates.io API (`/api/v1/crates?q=modbus`), crate metadata and
upstream `Cargo.toml`/`lib.rs` at the default branch. Negative search results are not proof that
no such crate exists.

| Crate | Version | URL | no_std | License (verified from) | What it does | Missing for this capability |
|---|---|---|---|---|---|---|
| mbus-core | 0.16.0 | https://docs.rs/mbus-core, https://github.com/Raghava-Ch/modbus-rs | yes (`#![cfg_attr(not(doc), no_std)]` in `mbus-core/src/lib.rs`) | **GPL-3.0 or commercial** (`LICENSE` at repo root; crates.io reports `non-standard`, `license-file = "LICENSE"`) | Protocol types, function codes, transport traits for the modbus-rs client/server stack | License is copyleft: BLOCKED_LICENSE for reuse in an MIT/Apache package. Stack-oriented, no observation policy. Not used and not consulted for code. |
| rmodbus | 0.13.0 | https://github.com/alttch/rmodbus | yes with `default-features = false` (`#![cfg_attr(not(feature = "std"), no_std)]`; `default = ["std"]`) | Apache-2.0 (Cargo.toml, GitHub license API) | Server framework with register context storage | Server-side: answers requests from a context; no passive pairing, no policy findings. Depends on `ieee754`. |
| modbus-core | 0.2.0 | https://github.com/slowtec/modbus-core | yes (`#![no_std]`) | MIT OR Apache-2.0 (Cargo.toml SPDX header) | Codec for RTU/TCP requests/responses | `edition = "2024"`, `rust-version = "1.85"` exceeds this repository's 1.81 floor. `rtu::response_pdu_len` returns `Error::FnCode` for unknown function codes, while an observer must keep and report them. No policy layer. Candidate for a future optional bridge once the MSRV floor moves. |
| tokio-modbus | 0.17.0 | https://github.com/slowtec/tokio-modbus | no (tokio, std) | MIT OR Apache-2.0 (crates.io metadata) | Async client/server | std + Tokio; not embeddable; no observation. |
| modbus-rtu | 1.3.1 | https://crates.io/crates/modbus-rtu | no (defaults pull `serialport`, `tokio`) | MIT (crates.io metadata; no repository link, source not inspected) | RTU master | std-only master; no observation. |
| modbus | 1.1.3 | https://github.com/hirschenberger/modbus-rs | not checked | not checked | std TCP client | Client only. |
| crc | 3.4.0 | local source `~/.cargo/registry/src/*/crc-3.4.0`, `crc-catalog-2.5.0` | yes | MIT OR Apache-2.0 (local Cargo.toml) | Generic CRC engine; catalogue has `CRC_16_MODBUS` (poly 0x8005 reflected = 0xA001, init 0xFFFF, refin/refout, xorout 0, check 0x4B37, residue 0) | `rust-version = "1.83"` exceeds the 1.81 floor. The 10-line bitwise CRC is implemented locally instead and tested against the catalogue check value. A checksum is not a cryptographic primitive. |

Decision: **CREATE** a zero-dependency observation/policy crate. Its small, lenient frame
parser keeps unknown and user-defined function codes instead of rejecting them.

## Public API (sketch)

```rust
pub fn crc16_modbus(data: &[u8]) -> u16;
pub struct Pdu<'a>;           // parse(&[u8]) -> Result<Pdu, Error>; function(), raw_function(), data(), is_exception(), category()
pub struct MbapHeader { transaction_id, protocol_id, length, unit_id }
pub struct TcpAdu<'a>;        // header(), pdu()
pub fn parse_tcp_adu(&[u8]) -> Result<(TcpAdu<'_>, &[u8]), Error>;   // returns trailing bytes
pub struct RtuAdu<'a>;        // address(), pdu(), crc()
pub fn parse_rtu_adu(&[u8]) -> Result<RtuAdu<'_>, Error>;
pub enum FunctionCode { ReadCoils, ..., UserDefined(u8), Unknown(u8) }
pub enum FunctionCategory { Read, Write, Diagnostic, Identification, Encapsulated, UserDefined, Unknown }
pub enum ExceptionCode { IllegalFunction, ..., Unknown(u8) }
pub fn validate_request(&Pdu) -> Result<(), FieldIssue>;
pub fn validate_response(&Pdu) -> Result<(), FieldIssue>;
pub struct FunctionSet;       // 128-bit set of permitted function codes; reads() = {1,2,3,4}
pub struct ObservationPolicy { permitted, exception_storm_threshold, exception_window_us, response_timeout_us }
pub struct Observer<const UNITS: usize, const PENDING: usize>;
    // observe_tcp(&[u8], Direction, now_us) / observe_tcp_adu(&TcpAdu, ..)
    // observe_rtu(&[u8], Direction, now_us) / observe_rtu_adu(&RtuAdu, ..) -> Findings
pub enum Finding { Malformed(Error), InvalidRequest{..}, InvalidResponse{..}, FunctionNotPermitted{..},
    BroadcastWrite{..}, StateChangingDiagnostic{..}, ExceptionResponse{..}, ExceptionStorm{..},
    UnmatchedResponse{..}, ResponseFunctionMismatch{..}, DuplicateTransaction{..},
    PairingTableFull{..}, RequestsTimedOut{..}, ReservedAddress{..} }
pub struct Findings;          // fixed capacity 8 + dropped counter
```

## Input/output formats

- Modbus TCP ADU (Modbus Messaging on TCP/IP Implementation Guide V1.0b §3.1.3, MBAP header): transaction id u16 BE,
  protocol id u16 BE (must be 0 for Modbus), length u16 BE (= unit id + PDU bytes), unit id u8,
  then the PDU. PDU size is at most 253 bytes (Application Protocol Spec V1.1b3 §4.1), so the length
  field must be 2..=254.
- Modbus RTU ADU (Modbus over Serial Line V1.02 §2.5.1): address u8, PDU, CRC-16 sent low byte first.
  The ADU is 4..=256 bytes. Address 0 is broadcast, 1..=247 are individual server addresses, and
  248..=255 are reserved (§2.2).
- CRC-16/MODBUS: reflected polynomial 0xA001, init 0xFFFF, no final XOR (Serial Line V1.02
  §6.2.2; CRC catalogue `CRC-16/MODBUS`, check 0x4B37 for ASCII "123456789").
- Request field ranges (Application Protocol Spec V1.1b3 §6.x, paraphrased): read coils / discrete
  inputs quantity 1..=2000; read holding / input registers 1..=125; write single coil value
  0x0000 or 0xFF00; write multiple coils quantity 1..=1968 with byte count = ceil(qty/8);
  write multiple registers 1..=123 with byte count = 2·qty; read/write multiple registers read
  quantity 1..=125, write quantity 1..=121, write byte count = 2·write qty; read device
  identification (FC 43 / MEI 14) read-device-id code 1..=4. Start address + quantity must not
  exceed 0x10000.
- Exception responses: function code | 0x80, one exception code byte (§7). Codes 1-6, 8, 0x0A,
  0x0B are named; others are `Unknown(x)`.

Output: typed `Finding` values (code, severity, class) in a bounded `Findings` value per frame,
plus cumulative `Stats`.

## Invariants

- No panic on any input. All slicing uses `split_first`, `split_first_chunk`, `split_last_chunk`,
  `split_at_checked` or `get`.
- At most 8 findings per observed frame. Extra findings increment `Findings::dropped` and `Stats::findings_dropped`.
- Pending table holds at most `PENDING` requests. When it is full, the oldest is evicted and a
  `PairingTableFull` finding is emitted. Per-unit exception windows hold at most `UNITS` units;
  further units are counted in `Stats::untracked_units`.
- Counters saturate.
- Time comes from the caller (`now_us`). A clock that goes backwards never expires entries
  (saturating subtraction).

## Resource limits

`Observer<U, P>` size estimate: `P × ~24 B + U × ~24 B + ~64 B`. For `Observer<16, 32>` that is
≈1.2 KiB (estimate, not measured). No heap. Work per frame is O(P + U + PDU length).

## Error model

`Error` (`#[non_exhaustive]`, `Copy`): `Truncated`, `TooLong { len }`, `EmptyPdu`,
`ProtocolId(u16)`, `LengthOutOfRange(u16)`, `CrcMismatch { computed, received }`,
`TrailingBytes { extra }`, `InvalidFunctionCode(u8)`. Field-level problems are `FieldIssue` values
inside findings, not errors.

## Dependencies / features

None by default. Features `alloc`, `std` are reserved and empty. Dev-dependency `proptest`.
Fuzz package depends on `libfuzzer-sys`.

## Licensing rationale

Independent implementation from public Modbus Organization specifications (paraphrased, cited by
section). No code consulted from GPL `mbus-core`. MIT OR Apache-2.0.

## Threat model

Input is attacker-controlled bytes. Risks addressed: panics and out-of-bounds reads (checked
splitting), unbounded state (fixed tables with eviction), log flooding (bounded findings per
frame), data leakage (manual `Debug` for borrowed frame views prints lengths, not register data;
findings never carry register payload values). Residual risks: an adversary can evict pending
requests by flooding requests (reported as `PairingTableFull`), and can hide in RTU traffic if
the caller mis-assigns direction. Findings flag risk and do not prove intent.

## Synthetic examples

- TCP read holding registers request: `00 01 00 00 00 06 11 03 00 6B 00 03` (txn 1, unit 0x11,
  start 0x006B, qty 3), response `00 01 00 00 00 09 11 03 06 02 2B 00 00 00 64`.
- TCP write single register to unit 0: `00 02 00 00 00 06 00 06 00 01 00 03` gives
  `FunctionNotPermitted` and `BroadcastWrite`.
- Exception: `00 03 00 00 00 03 11 83 02` gives `ExceptionResponse { code: IllegalDataAddress }`.

## Acceptance cases

CRC check value 0x4B37 and residue 0. MBAP protocol id ≠ 0 rejected. Length 0, 1, 2, 254 and 255
handled. Truncated header and PDU, plus trailing bytes. Quantity boundaries 0/1/max/max+1 for
FC 1, 3, 15, 16, 23. Byte-count mismatch. Coil value. Exception codes known and unknown.
Pairing: matched, unmatched, mismatch, duplicate, table full eviction, timeout. Exception storm
threshold at exactly N. Broadcast write on RTU address 0 creates no pending entry. Reserved RTU
address. Proptest: no panic on arbitrary bytes for every parser and the observer.

## Validation status

NOT_RUN.
