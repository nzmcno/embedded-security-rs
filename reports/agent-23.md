# Report agent-23 — P2 backlog

Date: 2026-12-19. Phase: authoring only. Nothing was compiled, run or tested. No git operations.

## Decisions

| Capability | Decision | Output |
|---|---|---|
| storage-records | REUSE `sequential-storage` 8.0.2 | `specifications/storage-records.md`, `tasks/storage-records.md` |
| firmware-verification-adapter | CREATE `embedded-sec-secure-boot-block` (read-only parser); verification = REUSE/WRAP `espsign` deferred, on-device HARDWARE_REQUIRED | crate + spec + task |
| radio-observation-adapter | HARDWARE_REQUIRED (design note, adapter contract, 10-item hardware checklist) | spec + task |
| protocol-fixtures | Not yet justified (YAGNI) | spec + task |
| report-export | CREATE `embedded-sec-report-export` | crate + spec + task |
| resource-budget | CREATE `embedded-sec-resource-budget` | crate + spec + task |

## Research evidence (sources downloaded from static.crates.io and read; crates.io API metadata)

- sequential-storage 8.0.2: no_std (`cfg_attr`), `QueueStorage::{push, peek, pop, iter, space_left}`, `MapStorage`, embedded-storage-async 0.4.1, edition 2024, MSRV 1.87. ekv 1.0.0 / tickv 2.0.0 use their own flash traits and have no FIFO.
- ESP flash glue: esp-hal 1.3.0 `flash::Flash` does not implement embedded-storage; esp-bootloader-esp-idf 0.7.0 `FlashRegion` does (blocking 0.3); embassy-embedded-hal 0.6.0 `BlockingAsync` bridges to async. esp-storage 0.11.0 is deprecated.
- Secure Boot v2 block layout verified from the ESP-IDF ESP32-S3 guide and Apache-2.0 headers; CRC = `esp_rom_crc32_le(0, …)` = CRC-32/ISO-HDLC (independently confirmed by `espsign` source). ESP32-S3 uses RSA (version 2); ECDSA (version 3) is for other chips.
- espsign 0.1.0 (MIT OR Apache-2.0) already verifies RSA SBv2 blocks (alloc, rsa 0.9, async I/O, first slot only, panics on small buffer). rsa 0.10.0 requires alloc, MSRV 1.87.
- esp-radio: latest 1.0.0-rc.0 (2026-12-10, MSRV 1.100.0); 0.18.0 (MSRV 1.88); esp-wifi 0.15.1 is the superseded name. Sniffer API unstable; bt-hci version skew with trouble-host 0.8.0.
- JSON/CBOR: serde-json-core 0.7.0 (serde, MSRV 1.87), emjson 0.1.1 (documents unchecked nesting, MSRV 1.89), minicbor 2.3.1 (BlueOak-1.0.0 — not on the pre-approved license list).
- Rate/budget: only rate-limiter-only crates (reliakit-ratelimit, throttle-machines, burster, ratelock) and qubit-budget (not no_std, MSRV 1.100.1).

## Coordinator MSRV rule compliance

Only runtime dependency: optional `sha2 = "0.10"` (MSRV 1.72) in secure-boot-block. No sha2 0.11 / digest 0.11 / hmac 0.13 / zeroize 1.9. minicbor, portable-atomic, sequential-storage were evaluated but **not** depended on (MSRVs recorded: sequential-storage 1.87, portable-atomic 1.34, minicbor edition 2024 without rust-version). `crc` 3.4 (MSRV 1.83) avoided by a 20-line table-free CRC-32 (non-cryptographic). proptest/serde_json/libfuzzer-sys are dev/fuzz only.

## Static self-review findings (fixed during review)

1. `block.rs` `take()`: coercing `&mut &'a [u8]` directly would shorten the lifetime → changed to copy `*rest` into a `&'a [u8]`.
2. `sector.rs` `slot()`: bound the field to an explicit `&'a [u8]` before `get` so returned blocks carry `'a`.
3. `rate.rs` doc example: retry estimate was wrong (990) — refill point stays at 0 ms while full, so 1000 − 20 = 980.
4. `tests/cbor_rfc8949.rs`: zero-length buffer case finishes as an empty CBOR sequence (not `Incomplete`) — test split into the two cases.
5. secure-boot `tests/properties.rs`: flips in the 16 padding bytes (outside CRC) keep a block valid — `prop_assume!` excludes them.
6. `block.rs` Debug test: "2222" could occur in the printed CRC hex — assertion made specific to a 12-char run.
7. resource-budget `tests/properties.rs`: removed a dead initial assignment.
8. Example `session_budget.rs`: replaced a misleading `map_err(InvalidConfig)` with `expect` on an infallible `String` write.
9. Specs synced with code (`TableWriter` lifetime `'c`, `row_display`, `Account::resource`).
10. Doc-example table outputs recomputed with an independent script (layout strings match).

Checked: `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` on all three crates; no `unwrap`/`expect`/unchecked indexing outside tests (constant-range indexing on a fixed `[u8; 9]` CBOR head only); all arithmetic checked/saturating; no recursion; MSRV-1.81 APIs only (`split_first_chunk` 1.77, `split_at_mut_checked` 1.80, `core::error::Error` 1.81, let-else).

## Unresolved issues / assumptions

- Nothing compiled. Highest-risk constructs for the compiler: closures borrowing `self.out` inside `TableWriter` methods; `&[&dyn Display]` array-literal coercions in tests; `format_args!` inside `debug_struct().field()`.
- Secure-boot fixtures are synthetic; no real signed image has been parsed. Modulus/signature word order is exposed raw and not interpreted.
- `SignatureBlock` accepts non-zero reserved/padding bytes (mirrors ROM validation); reported, not rejected.
- JSON writer does not detect duplicate keys; CBOR encoder does not order/validate map keys.
- Registry ids from another registry are only detected when out of range.
- radio-observation-adapter and storage-records hardware validation outstanding; bt-hci version skew unresolved.
