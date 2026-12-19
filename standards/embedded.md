# Embedded standard

## Crate skeleton

```rust
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;
```

```toml
[features]
default = []
alloc = []
std = ["alloc"]
```

## Toolchain and target

- Edition `2021`, `rust-version = "1.81"` (needed for `core::error::Error`). The Xtensa toolchain distributed by `espup` tracks upstream stable releases; 1.81 is a conservative floor, unverified against a specific `esp` channel build.
- First target: ESP32-S3, `xtensa-esp32s3-none-elf`. Portable crates must also make sense on `thumbv7em-none-eabihf` and `riscv32imc-unknown-none-elf`; nothing in a portable crate may name an ESP type.
- Do not assume PSRAM, a specific flash size or a specific board.

## Resource bounds

- No heap in parsing paths. Allocation-dependent conveniences live behind `alloc`.
- Every collection has an explicit capacity: const generics (`Table<const N: usize>`) or caller-provided slices. Document the capacity's effect on RAM: `size_of::<Entry>() * N` plus fixed overhead (estimate; not measured).
- Every loop over input is bounded by the input length or an explicit limit (max records, max nesting, max options, work budget).
- Recursion is forbidden on input-driven paths unless depth-limited by a documented constant.
- Prefer `u32`/`u16` counters with saturating or checked arithmetic; document overflow behaviour.
- Time is passed in by the caller (e.g. `now_ms: u64`). Libraries never read clocks.
- Explicit endianness: `u16::from_be_bytes`, never transmute.

## Classification

Each package declares one of: `PORTABLE_NO_STD`, `ESP32_ADAPTER`, `EXTERNAL_HARDWARE`, `HOST_ONLY`. Compatibility is always `DESIGNED_NOT_VERIFIED` until measured on hardware.

## ESP32-S3 facts that constrain designs

- 2.4 GHz Wi-Fi (802.11 b/g/n) and Bluetooth LE 5 only. No 5 GHz, no Bluetooth Classic, no NFC, no LF RFID, no sub-GHz, no LoRa, no 802.15.4 radio. Those need external transceivers.
- USB OTG and USB Serial/JTAG are distinct peripherals; role, connector wiring and power must be verified per board.
- CAN (TWAI) requires an external transceiver for a real bus.

## Dependency MSRV pins (found 2026-12-19, from local registry source)

`sha2 0.11`, `hmac 0.13`, `digest 0.11` and `zeroize 1.9.x` declare Rust 1.85+ (edition 2024). To keep the 1.81 floor, packages pin `sha2 = "0.10"`, `hmac = "0.12"`, `digest = "0.10"`, `zeroize = ">=1.6, <1.9"`. `proptest 1.12` declares Rust 1.88, so the test host toolchain is newer than the library MSRV; that is acceptable because dev-dependencies never reach the target.
